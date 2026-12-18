package research

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/khoipm06/continuant/documents"
)

const (
	defaultMaxConcurrency = 4
	maxResearchSources    = 24
)

// SourceSpec identifies a remote web or PDF source URL to fetch in parallel.
type SourceSpec struct {
	URL        string `json:"url"`
	SourceKind string `json:"source_kind,omitempty"` // web, pdf, feed
	Label      string `json:"label,omitempty"`
}

// PDFSource provides an in-memory PDF payload (e.g., uploaded or already fetched) for isolated PDF search.
type PDFSource struct {
	Title       string `json:"title"`
	SourceURL   string `json:"source_url,omitempty"`
	WorkingLink string `json:"working_link,omitempty"`
	Data        []byte `json:"data"`
}

// PDFSearchResult aggregates page-level PDF search hits with provenance.
type PDFSearchResult struct {
	Title       string               `json:"title"`
	SourceURL   string               `json:"source_url,omitempty"`
	WorkingLink string               `json:"working_link,omitempty"`
	PageCount   int                  `json:"page_count"`
	Matches     []documents.PDFMatch `json:"matches"`
}

// CoverageGap records a source or provider that could not be inspected (e.g., missing API access).
type CoverageGap struct {
	Source  string `json:"source"`
	Reason  string `json:"reason"` // missing_api_access, source_unreachable, blocked_url, invalid_content
	Details string `json:"details,omitempty"`
}

// ResearchRequest specifies a parallel research query across web, PDFs, and authorized observations.
type ResearchRequest struct {
	Workspace          string        `json:"workspace"`
	Query              string        `json:"query"`
	Sources            []SourceSpec  `json:"sources,omitempty"`
	PDFs               []PDFSource   `json:"pdfs,omitempty"`
	Observations       []Observation `json:"observations,omitempty"`
	UnavailableSources []CoverageGap `json:"unavailable_sources,omitempty"`
}

// Citation links a ranked source to its verified working link.
type Citation struct {
	ObservationID string  `json:"observation_id"`
	Title         string  `json:"title"`
	WorkingLink   string  `json:"working_link"`
	SourceKind    string  `json:"source_kind"`
	Score         float64 `json:"score"`
}

// ResearchReport summarizes parallel findings, ranked sources, PDF hits, conflicts, and coverage.
type ResearchReport struct {
	Workspace        string            `json:"workspace"`
	Query            string            `json:"query"`
	GeneratedAt      time.Time         `json:"generated_at"`
	Coverage         string            `json:"coverage"` // complete, partial, none
	SourcesTotal     int               `json:"sources_total"`
	SourcesSucceeded int               `json:"sources_succeeded"`
	MissingSources   []CoverageGap     `json:"missing_sources,omitempty"`
	RankedSources    []RankedSource    `json:"ranked_sources"`
	WorkingCitations []Citation        `json:"working_citations"`
	PDFMatches       []PDFSearchResult `json:"pdf_matches,omitempty"`
	Conflicts        []ConflictGroup   `json:"conflicts,omitempty"`
	Summary          string            `json:"summary"`
}

// EngineConfig configures the parallel research engine.
type EngineConfig struct {
	Fetcher        Fetcher
	Reader         *IsolatedReader
	MaxConcurrency int
	Now            func() time.Time
}

// Engine discovers sources, searches PDFs, isolates untrusted inputs, ranks sources,
// compares conflicting claims in parallel, and reports partial coverage transparently.
type Engine struct {
	fetcher        Fetcher
	reader         *IsolatedReader
	maxConcurrency int
	now            func() time.Time
}

// NewEngine creates a parallel research Engine.
func NewEngine(cfg EngineConfig) *Engine {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	fetcher := cfg.Fetcher
	if fetcher == nil {
		fetcher = &SafeHTTPFetcher{}
	}
	reader := cfg.Reader
	if reader == nil {
		reader = NewIsolatedReader(nowFn)
	}
	conc := cfg.MaxConcurrency
	if conc <= 0 {
		conc = defaultMaxConcurrency
	}
	return &Engine{
		fetcher:        fetcher,
		reader:         reader,
		maxConcurrency: conc,
		now:            nowFn,
	}
}

// Research executes parallel discovery, PDF search, isolation, ranking, and conflict analysis.
func (e *Engine) Research(ctx context.Context, req ResearchRequest) (ResearchReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	query := strings.TrimSpace(req.Query)
	if query == "" {
		return ResearchReport{}, errors.New("research query is required")
	}
	if len(req.Sources)+len(req.PDFs)+len(req.Observations) > maxResearchSources {
		return ResearchReport{}, fmt.Errorf("too many research sources (max %d)", maxResearchSources)
	}

	var (
		mu         sync.Mutex
		collected  []Observation
		gaps       = append([]CoverageGap(nil), req.UnavailableSources...)
		pdfResults []PDFSearchResult
		wg         sync.WaitGroup
		sem        = make(chan struct{}, e.maxConcurrency)
	)

	// 1. Fetch & isolate remote sources in parallel with bounded concurrency.
	for _, src := range req.Sources {
		src := src
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				mu.Lock()
				gaps = append(gaps, CoverageGap{
					Source:  fallbackLabel(src.Label, src.URL),
					Reason:  "source_unreachable",
					Details: ctx.Err().Error(),
				})
				mu.Unlock()
				return
			}

			res, err := e.fetcher.Fetch(ctx, src.URL)
			if err != nil {
				reason := "source_unreachable"
				if errors.Is(err, ErrAccessUnavailable) {
					reason = "missing_api_access"
				} else if errors.Is(err, ErrBlockedURL) {
					reason = "blocked_url"
				}
				mu.Lock()
				gaps = append(gaps, CoverageGap{
					Source:  fallbackLabel(src.Label, src.URL),
					Reason:  reason,
					Details: err.Error(),
				})
				mu.Unlock()
				return
			}

			obs, err := e.reader.ReadFetched(req.Workspace, src.SourceKind, res)
			if err != nil {
				mu.Lock()
				gaps = append(gaps, CoverageGap{
					Source:  fallbackLabel(src.Label, src.URL),
					Reason:  "invalid_content",
					Details: err.Error(),
				})
				mu.Unlock()
				return
			}
			if obs.Title == "" && src.Label != "" {
				obs.Title = src.Label
			}
			// If remote resource was a PDF, also run PDF search on it.
			var pdfHit *PDFSearchResult
			if obs.SourceKind == "pdf" {
				if matches, mErr := documents.SearchPDF(res.Body, query); mErr == nil && len(matches) > 0 {
					pdfHit = &PDFSearchResult{
						Title:       fallbackTitle(obs),
						SourceURL:   obs.SourceURL,
						WorkingLink: obs.WorkingLink,
						PageCount:   obs.PDFPageCount,
						Matches:     matches,
					}
				}
			}

			mu.Lock()
			collected = append(collected, obs)
			if pdfHit != nil {
				pdfResults = append(pdfResults, *pdfHit)
			}
			mu.Unlock()
		}()
	}

	// 2. Inspect and search inline PDFs in parallel.
	for _, pdfSrc := range req.PDFs {
		pdfSrc := pdfSrc
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			insp, err := documents.InspectPDF(pdfSrc.Data)
			if err != nil {
				mu.Lock()
				gaps = append(gaps, CoverageGap{
					Source:  fallbackLabel(pdfSrc.Title, pdfSrc.SourceURL),
					Reason:  "invalid_content",
					Details: err.Error(),
				})
				mu.Unlock()
				return
			}
			linkStatus := LinkInvalid
			sourceURL := strings.TrimSpace(pdfSrc.SourceURL)
			if strings.TrimSpace(pdfSrc.WorkingLink) != "" {
				sourceURL = strings.TrimSpace(pdfSrc.WorkingLink)
				linkStatus = LinkVerified
			} else if strings.HasPrefix(strings.ToLower(sourceURL), "https://") {
				linkStatus = LinkVerified
			}
			obs := e.reader.IsolateText(IsolateInput{
				Workspace:  req.Workspace,
				SourceURL:  sourceURL,
				SourceKind: "pdf",
				Title:      pdfSrc.Title,
				RawText:    insp.FullText,
				LinkStatus: linkStatus,
				PDFPages:   insp.PageCount,
			})
			matches, _ := documents.SearchPDF(pdfSrc.Data, query)
			mu.Lock()
			collected = append(collected, obs)
			if len(matches) > 0 {
				pdfResults = append(pdfResults, PDFSearchResult{
					Title:       fallbackTitle(obs),
					SourceURL:   obs.SourceURL,
					WorkingLink: obs.WorkingLink,
					PageCount:   insp.PageCount,
					Matches:     matches,
				})
			}
			mu.Unlock()
		}()
	}

	wg.Wait()

	// 3. Re-sanitize any pre-supplied observations (e.g. from social feeds) strictly after
	// parallel fetches complete so trust boundaries can never be bypassed and slice writes never race.
	for _, rawObs := range req.Observations {
		if rawObs.CoverageError != "" {
			gaps = append(gaps, CoverageGap{
				Source:  fallbackLabel(rawObs.Title, rawObs.SourceURL),
				Reason:  "missing_api_access",
				Details: rawObs.CoverageError,
			})
			continue
		}
		iso := e.reader.IsolateText(IsolateInput{
			Workspace:   req.Workspace,
			SourceURL:   rawObs.SourceURL,
			SourceKind:  fallbackLabel(rawObs.SourceKind, "feed"),
			Title:       rawObs.Title,
			Author:      rawObs.Author,
			AccountID:   rawObs.AccountID,
			RawText:     rawObs.Excerpt,
			PublishedAt: rawObs.PublishedAt,
			LinkStatus:  rawObs.LinkStatus,
			PDFPages:    rawObs.PDFPageCount,
		})
		collected = append(collected, iso)
	}

	ranked := RankSources(query, collected, e.now().UTC())
	conflicts := DetectConflicts(ranked)

	citations := make([]Citation, 0, len(ranked))
	for _, rs := range ranked {
		if rs.Observation.LinkStatus == LinkVerified && rs.Observation.WorkingLink != "" {
			citations = append(citations, Citation{
				ObservationID: rs.Observation.ID,
				Title:         fallbackTitle(rs.Observation),
				WorkingLink:   rs.Observation.WorkingLink,
				SourceKind:    rs.Observation.SourceKind,
				Score:         rs.Score,
			})
		}
	}

	totalSources := len(collected) + len(gaps)
	coverage := "none"
	switch {
	case len(collected) > 0 && len(gaps) == 0:
		coverage = "complete"
	case len(collected) > 0 && len(gaps) > 0:
		coverage = "partial"
	default:
		coverage = "none"
	}

	summary := formatResearchSummary(query, coverage, ranked, citations, conflicts, gaps)

	return ResearchReport{
		Workspace:        strings.TrimSpace(req.Workspace),
		Query:            query,
		GeneratedAt:      e.now().UTC(),
		Coverage:         coverage,
		SourcesTotal:     totalSources,
		SourcesSucceeded: len(collected),
		MissingSources:   gaps,
		RankedSources:    ranked,
		WorkingCitations: citations,
		PDFMatches:       pdfResults,
		Conflicts:        conflicts,
		Summary:          summary,
	}, nil
}

func formatResearchSummary(query, coverage string, ranked []RankedSource, citations []Citation, conflicts []ConflictGroup, gaps []CoverageGap) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Research summary for %q (coverage: %s; %d source(s) inspected).", query, coverage, len(ranked))
	if len(gaps) > 0 {
		b.WriteString("\nPartial coverage gaps:")
		for _, g := range gaps {
			fmt.Fprintf(&b, "\n- %s (%s): %s", g.Source, g.Reason, g.Details)
		}
	}
	if len(conflicts) > 0 {
		b.WriteString("\nConflicting claims detected:")
		for _, c := range conflicts {
			fmt.Fprintf(&b, "\n- Topic [%s] (%s):", c.Topic, c.Reason)
			for _, pos := range c.Positions {
				link := pos.WorkingLink
				if link == "" {
					link = "no verified link"
				}
				fmt.Fprintf(&b, "\n  * %s (%s): %q", pos.SourceTitle, link, pos.Claim)
			}
		}
	}
	if len(citations) > 0 {
		b.WriteString("\nWorking links:")
		for _, cit := range citations {
			fmt.Fprintf(&b, "\n- %s: %s", cit.Title, cit.WorkingLink)
		}
	}
	return b.String()
}

func fallbackLabel(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}
