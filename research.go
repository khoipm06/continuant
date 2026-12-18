package main

import (
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/khoipm06/continuant/connectors/social"
	"github.com/khoipm06/continuant/documents"
	"github.com/khoipm06/continuant/research"
)

const (
	researchMaxJSONBytes      = 1 << 20
	researchMaxPDFUploadBytes = 512 * 1024
)

// ResearchConfig configures the owner-authenticated /api/research/* HTTP handler.
// Mount in server.go on `/api/research` and `/api/research/`.
type ResearchConfig struct {
	Dir        string
	OwnerToken string
	Now        func() time.Time
	Engine     *research.Engine
	Interests  *research.InterestStore
	Social     *social.Service // optional: enables querying authorized feeds in /api/research/query
}

// ResearchHandler serves authenticated parallel research, PDF search, and interest-provenance endpoints.
type ResearchHandler struct {
	ownerToken string
	now        func() time.Time
	engine     *research.Engine
	interests  *research.InterestStore
	social     *social.Service
}

// newResearchHandler constructs an owner-authenticated HTTP handler for /api/research/*.
func newResearchHandler(cfg ResearchConfig) (*ResearchHandler, error) {
	if strings.TrimSpace(cfg.Dir) == "" {
		return nil, errors.New("research directory is required")
	}
	if err := connectorsValidateOwnerToken(cfg.OwnerToken); err != nil {
		return nil, err
	}
	absDir, err := filepath.Abs(cfg.Dir)
	if err != nil {
		return nil, err
	}
	if err := connectorsPrepareDataDir(absDir); err != nil {
		return nil, err
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	engine := cfg.Engine
	if engine == nil {
		engine = research.NewEngine(research.EngineConfig{Now: nowFn})
	}
	interests := cfg.Interests
	if interests == nil {
		interests, err = research.OpenInterestStore(absDir, nowFn)
		if err != nil {
			return nil, err
		}
	}
	return &ResearchHandler{
		ownerToken: cfg.OwnerToken,
		now:        nowFn,
		engine:     engine,
		interests:  interests,
		social:     cfg.Social,
	}, nil
}

// ServeHTTP enforces owner Bearer authentication and strict security headers before routing.
func (h *ResearchHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setConnectorSecurityHeaders(w)
	if !isOwnerVerifiedContext(r) && !connectorsAuthorizeBearer(r, h.ownerToken) {
		connectorsWriteUnauthorized(w)
		return
	}

	p := r.URL.Path
	switch {
	case p == "/api/research/query":
		h.handleQuery(w, r)
	case p == "/api/research/pdf/search":
		h.handlePDFSearch(w, r)
	case p == "/api/research/interests" || strings.HasPrefix(p, "/api/research/interests/"):
		h.handleInterests(w, r)
	default:
		connectorsWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

type researchPDFUpload struct {
	Title       string `json:"title"`
	SourceURL   string `json:"source_url,omitempty"`
	WorkingLink string `json:"working_link,omitempty"`
	DataBase64  string `json:"data_base64"`
}

type researchQueryHTTPRequest struct {
	Workspace          string                    `json:"workspace"`
	Query              string                    `json:"query"`
	Sources            []research.SourceSpec     `json:"sources,omitempty"`
	Feeds              []social.FetchFeedRequest `json:"feeds,omitempty"`
	PDFs               []researchPDFUpload       `json:"pdfs,omitempty"`
	Observations       []research.Observation    `json:"observations,omitempty"`
	UnavailableSources []research.CoverageGap    `json:"unavailable_sources,omitempty"`
	RecordInterest     bool                      `json:"record_interest,omitempty"`
}

func (h *ResearchHandler) handleQuery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req researchQueryHTTPRequest
	if err := connectorsDecodeJSONBody(w, r, researchMaxJSONBytes, &req); err != nil {
		connectorsWriteDecodeError(w, err)
		return
	}
	if strings.TrimSpace(req.Workspace) == "" || strings.TrimSpace(req.Query) == "" {
		connectorsWriteJSONError(w, http.StatusBadRequest, "workspace and query are required")
		return
	}

	pdfs := make([]research.PDFSource, 0, len(req.PDFs))
	for _, up := range req.PDFs {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(up.DataBase64))
		if err != nil {
			connectorsWriteJSONError(w, http.StatusBadRequest, "invalid base64 pdf payload")
			return
		}
		if len(raw) > researchMaxPDFUploadBytes {
			connectorsWriteJSONError(w, http.StatusRequestEntityTooLarge, "pdf payload exceeds size limit")
			return
		}
		pdfs = append(pdfs, research.PDFSource{
			Title:       up.Title,
			SourceURL:   up.SourceURL,
			WorkingLink: up.WorkingLink,
			Data:        raw,
		})
	}

	obs := append([]research.Observation(nil), req.Observations...)
	gaps := append([]research.CoverageGap(nil), req.UnavailableSources...)

	for _, feedReq := range req.Feeds {
		if feedReq.Workspace == "" {
			feedReq.Workspace = req.Workspace
		}
		if h.social == nil {
			gaps = append(gaps, research.CoverageGap{
				Source:  feedReq.Platform,
				Reason:  "missing_api_access",
				Details: "social feed connector is not configured",
			})
			continue
		}
		feedRes, gap, err := h.social.FetchFeed(r.Context(), feedReq)
		if err != nil {
			if gap != nil {
				gaps = append(gaps, *gap)
			} else {
				gaps = append(gaps, research.CoverageGap{
					Source:  feedReq.Platform,
					Reason:  "missing_api_access",
					Details: err.Error(),
				})
			}
			continue
		}
		obs = append(obs, feedRes.Observations...)
	}

	report, err := h.engine.Research(r.Context(), research.ResearchRequest{
		Workspace:          req.Workspace,
		Query:              req.Query,
		Sources:            req.Sources,
		PDFs:               pdfs,
		Observations:       obs,
		UnavailableSources: gaps,
	})
	if err != nil {
		writeConnectorError(w, err)
		return
	}

	if req.RecordInterest {
		_, _ = h.interests.RecordInterest(research.RecordInterestRequest{
			Workspace: req.Workspace,
			Topic:     req.Query,
			Provenance: research.InterestProvenance{
				SourceKind: "research_query",
				SourceID:   "query:" + report.GeneratedAt.Format(time.RFC3339Nano),
				Trust:      research.TrustOwner,
				ObservedAt: report.GeneratedAt,
			},
		})
	}

	connectorsWriteJSON(w, http.StatusOK, report)
}

func (h *ResearchHandler) handlePDFSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Query      string `json:"query"`
		Title      string `json:"title,omitempty"`
		DataBase64 string `json:"data_base64"`
	}
	if err := connectorsDecodeJSONBody(w, r, researchMaxJSONBytes, &req); err != nil {
		connectorsWriteDecodeError(w, err)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.DataBase64))
	if err != nil {
		connectorsWriteJSONError(w, http.StatusBadRequest, "invalid base64 pdf payload")
		return
	}
	if len(raw) > researchMaxPDFUploadBytes {
		connectorsWriteJSONError(w, http.StatusRequestEntityTooLarge, "pdf payload exceeds size limit")
		return
	}
	insp, err := documents.InspectPDF(raw)
	if err != nil {
		connectorsWriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	matches, err := documents.SearchPDF(raw, req.Query)
	if err != nil {
		connectorsWriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	connectorsWriteJSON(w, http.StatusOK, map[string]any{
		"title":      req.Title,
		"page_count": insp.PageCount,
		"matches":    matches,
		"trust":      research.TrustUntrusted,
	})
}

func (h *ResearchHandler) handleInterests(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/api/research/interests" {
		switch r.Method {
		case http.MethodGet:
			ws := strings.TrimSpace(r.URL.Query().Get("workspace"))
			if ws == "" {
				connectorsWriteJSONError(w, http.StatusBadRequest, "workspace is required")
				return
			}
			items, err := h.interests.ListInterests(ws)
			if err != nil {
				connectorsWriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			connectorsWriteJSON(w, http.StatusOK, items)
		case http.MethodPost:
			var req research.RecordInterestRequest
			if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
				connectorsWriteDecodeError(w, err)
				return
			}
			rec, err := h.interests.RecordInterest(req)
			if err != nil {
				if errors.Is(err, research.ErrUntrustedIdentityMutation) {
					connectorsWriteJSONError(w, http.StatusForbidden, err.Error())
					return
				}
				connectorsWriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			connectorsWriteJSON(w, http.StatusCreated, rec)
		default:
			w.Header().Set("Allow", "GET, POST")
			connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	rest := strings.TrimPrefix(p, "/api/research/interests/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] != "delete" {
		connectorsWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Workspace string `json:"workspace"`
	}
	if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
		connectorsWriteDecodeError(w, err)
		return
	}
	if err := h.interests.DeleteInterest(req.Workspace, parts[0]); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			connectorsWriteJSONError(w, http.StatusNotFound, "interest not found")
			return
		}
		connectorsWriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	connectorsWriteJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}
