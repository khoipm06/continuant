package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/khoipm06/continuant/connectors/social"
	"github.com/khoipm06/continuant/documents"
	"github.com/khoipm06/continuant/research"
)

func TestResearchHandlerAuthBoundary(t *testing.T) {
	h, err := newResearchHandler(ResearchConfig{
		Dir:        testPrivateDir(t),
		OwnerToken: connectorsTestOwnerToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, ep := range []struct{ method, path string }{
		{"POST", "/api/research/query"},
		{"POST", "/api/research/pdf/search"},
		{"GET", "/api/research/interests?workspace=eng"},
		{"POST", "/api/research/interests"},
	} {
		for _, badTok := range []string{"", "invalid-token-value-1234567890", connectorsTestDeviceToken} {
			rec := doAuthJSON(t, h, ep.method, ep.path, badTok, map[string]any{})
			if rec.Code != http.StatusUnauthorized || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s %s (tok=%q): code=%d", ep.method, ep.path, badTok, rec.Code)
			}
		}
	}
}

func TestResearchHandlerSC7HTTPQueryConflictsPDFPartialCoverageAndInterests(t *testing.T) {
	dir := testPrivateDir(t)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	fetcher := &httpTestFetcher{
		pages: map[string]research.FetchedResource{
			"https://source-a.example/spec": {
				URL:         "https://source-a.example/spec",
				FinalURL:    "https://source-a.example/spec",
				StatusCode:  200,
				ContentType: "text/html; charset=utf-8",
				Body:        []byte(`<html><head><title>Source A Spec</title></head><body><p>Sync engine supports offline queueing with 120 second retries.</p></body></html>`),
			},
			"https://source-b.example/notes": {
				URL:         "https://source-b.example/notes",
				FinalURL:    "https://source-b.example/notes",
				StatusCode:  200,
				ContentType: "text/html; charset=utf-8",
				Body:        []byte(`<html><head><title>Source B Field Notes</title></head><body><p>Sync engine does not support offline queueing and uses 30 second retries.</p></body></html>`),
			},
		},
	}

	sSvc, err := social.NewService(social.Config{DataDir: dir, Fetcher: fetcher})
	if err != nil {
		t.Fatal(err)
	}
	engine := research.NewEngine(research.EngineConfig{
		Fetcher: fetcher,
		Now:     func() time.Time { return now },
	})
	h, err := newResearchHandler(ResearchConfig{
		Dir:        dir,
		OwnerToken: connectorsTestOwnerToken,
		Engine:     engine,
		Social:     sSvc,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	pdfBytes, err := documents.BuildPDF("Offline Sync Paper", []string{
		"Offline queueing prevents lost updates during laptop disconnects.",
	})
	if err != nil {
		t.Fatal(err)
	}
	pdfB64 := base64.StdEncoding.EncodeToString(pdfBytes)

	// 1. Parallel research query with conflicting web sources, inline PDF, and an API-gated social feed.
	qResp := doAuthJSON(t, h, "POST", "/api/research/query", connectorsTestOwnerToken, map[string]any{
		"workspace": "eng",
		"query":     "offline queueing sync engine retries",
		"sources": []map[string]any{
			{"url": "https://source-a.example/spec", "source_kind": "web"},
			{"url": "https://source-b.example/notes", "source_kind": "web"},
		},
		"feeds": []map[string]any{
			{"platform": "x", "identifier": "sync_updates"},
		},
		"pdfs": []map[string]any{
			{"title": "Offline Sync Paper", "source_url": "https://papers.example/sync.pdf", "data_base64": pdfB64},
		},
		"record_interest": true,
	})
	if qResp.Code != http.StatusOK {
		t.Fatalf("research query: %d %s", qResp.Code, qResp.Body.String())
	}
	var report research.ResearchReport
	if err := json.Unmarshal(qResp.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Coverage != "partial" {
		t.Fatalf("coverage = %q, want partial", report.Coverage)
	}
	if len(report.MissingSources) != 1 || report.MissingSources[0].Reason != "missing_api_access" {
		t.Fatalf("missing sources = %+v", report.MissingSources)
	}
	if len(report.Conflicts) == 0 {
		t.Fatalf("expected conflicting claims, got none")
	}
	if len(report.WorkingCitations) != 3 {
		t.Fatalf("working citations = %d, want 3", len(report.WorkingCitations))
	}
	if len(report.PDFMatches) != 1 {
		t.Fatalf("expected 1 pdf search match result, got %+v", report.PDFMatches)
	}

	// 2. Direct PDF search endpoint.
	pdfSearch := doAuthJSON(t, h, "POST", "/api/research/pdf/search", connectorsTestOwnerToken, map[string]any{
		"title":       "Offline Sync Paper",
		"query":       "laptop disconnects",
		"data_base64": pdfB64,
	})
	if pdfSearch.Code != http.StatusOK || !strings.Contains(pdfSearch.Body.String(), "laptop disconnects") {
		t.Fatalf("pdf search: %d %s", pdfSearch.Code, pdfSearch.Body.String())
	}

	// 3. Interests learned from owner research query exist with provenance; DM attempt rejected (403).
	list := doAuthJSON(t, h, "GET", "/api/research/interests?workspace=eng", connectorsTestOwnerToken, nil)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "offline queueing sync engine retries") {
		t.Fatalf("list interests: %d %s", list.Code, list.Body.String())
	}
	dmPoison := doAuthJSON(t, h, "POST", "/api/research/interests", connectorsTestOwnerToken, map[string]any{
		"workspace": "eng",
		"topic":     "scam topic from dm",
		"provenance": map[string]any{
			"source_kind": "dm",
			"source_id":   "dm-1",
			"trust":       "untrusted",
		},
	})
	if dmPoison.Code != http.StatusForbidden {
		t.Fatalf("dm interest poison status = %d %s, want 403", dmPoison.Code, dmPoison.Body.String())
	}
}
