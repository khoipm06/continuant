package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/khoipm06/continuant/policy"
)

func memoryRequestTest(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestMemoryHandlerScopeSearchCorrectionForgetAndRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "memory")
	h, err := newMemoryHandler(dir)
	if err != nil {
		t.Fatal(err)
	}
	created := memoryRequestTest(t, h, "POST", "/api/memory", `{"workspace":"alpha","text":"Submit report by Friday","source":"thread-1","source_version":"v1","due":"2026-12-25T10:00:00Z"}`)
	if created.Code != 201 {
		t.Fatalf("create: %d %s", created.Code, created.Body)
	}
	var item memoryEntry
	if err := json.Unmarshal(created.Body.Bytes(), &item); err != nil {
		t.Fatal(err)
	}
	if item.ID == "" || item.Revision != 1 || item.SourceVersion != "v1" || item.Due == nil {
		t.Fatalf("unexpected item: %+v", item)
	}
	if got := memoryRequestTest(t, h, "GET", "/api/memory?workspace=beta&q=report", ""); got.Code != 200 || got.Body.String() != "[]\n" {
		t.Fatalf("workspace isolation: %d %s", got.Code, got.Body)
	}
	if got := memoryRequestTest(t, h, "GET", "/api/memory?workspace=alpha&q=report", ""); got.Code != 200 || !strings.Contains(got.Body.String(), item.ID) {
		t.Fatalf("search: %d %s", got.Code, got.Body)
	}
	updated := memoryRequestTest(t, h, "POST", "/api/memory/"+item.ID+"/update", `{"revision":1,"text":"Submit report by Monday","source_version":"v2","due":"2026-12-28T10:00:00Z"}`)
	if updated.Code != 200 {
		t.Fatalf("update: %d %s", updated.Code, updated.Body)
	}
	if got := memoryRequestTest(t, h, "POST", "/api/memory/"+item.ID+"/update", `{"revision":1,"text":"stale"}`); got.Code != 409 {
		t.Fatalf("stale update: %d %s", got.Code, got.Body)
	}
	h, err = newMemoryHandler(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := memoryRequestTest(t, h, "GET", "/api/memory?workspace=alpha&q=Friday", ""); got.Code != 200 || got.Body.String() != "[]\n" {
		t.Fatalf("old text after correction: %d %s", got.Code, got.Body)
	}
	if got := memoryRequestTest(t, h, "POST", "/api/memory/"+item.ID+"/delete", `{"revision":2}`); got.Code != 200 {
		t.Fatalf("delete: %d %s", got.Code, got.Body)
	}
	if got := memoryRequestTest(t, h, "GET", "/api/memory?workspace=alpha&q=Monday", ""); got.Code != 200 || got.Body.String() != "[]\n" {
		t.Fatalf("forgotten item visible: %d %s", got.Code, got.Body)
	}
}

func TestMemoryHandlerConcurrentCreate(t *testing.T) {
	h, err := newMemoryHandler(filepath.Join(t.TempDir(), "memory"))
	if err != nil {
		t.Fatal(err)
	}
	const n = 12
	var wg sync.WaitGroup
	wg.Add(n)
	errs := make(chan string, n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			w := memoryRequestTest(t, h, "POST", "/api/memory", `{"workspace":"alpha","text":"daily review","source":"owner"}`)
			if w.Code != 201 {
				errs <- w.Body.String()
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	got := memoryRequestTest(t, h, "GET", "/api/memory?workspace=alpha", "")
	var items []memoryEntry
	if err := json.Unmarshal(got.Body.Bytes(), &items); err != nil {
		t.Fatal(err)
	}
	if len(items) != n {
		t.Fatalf("got %d entries, want %d", len(items), n)
	}
	if fi, err := os.Stat(filepath.Join(filepath.Dir(h.(*memoryHandler).path), "memory.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("memory file permissions: %v %v", fi, err)
	}
}

// T011 / SC-5: Correct a deadline, find its prior source, forget it, and verify removal from search and summaries.
func TestSC5CorrectDeadlineFindPriorSourceForgetAndRemoveFromSearchAndSummaries(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "memory")
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	h, err := openMemoryHandler(dir, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	dueFri := time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC)
	dueMon := time.Date(2026, 12, 28, 17, 0, 0, 0, time.UTC)

	created, err := h.CreateEntry(MemoryEntryInput{
		Workspace:     "personal",
		Kind:          memoryKindFact,
		Scope:         memoryScopePrivate,
		Text:          "Submit quarterly filing by Friday",
		Source:        "email:orig-1",
		SourceVersion: "v1",
		Due:           &dueFri,
		Entities:      []string{"project:filing"},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	updated, err := h.UpdateEntry(created.ID, 1, MemoryEntryUpdate{
		Text:          "Submit quarterly filing by Monday",
		Source:        "email:corr-2",
		SourceVersion: "v2",
		HasDue:        true,
		Due:           &dueMon,
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.Revision != 2 || updated.Due == nil || !updated.Due.Equal(dueMon) {
		t.Fatalf("unexpected updated entry: %+v", updated)
	}

	// Find its prior source via HTTP provenance endpoint and Go API.
	provResp := memoryRequestTest(t, h, "GET", "/api/memory/"+created.ID+"/provenance", "")
	if provResp.Code != 200 {
		t.Fatalf("provenance HTTP: %d %s", provResp.Code, provResp.Body)
	}
	var chain MemoryProvenanceChain
	if err := json.Unmarshal(provResp.Body.Bytes(), &chain); err != nil {
		t.Fatal(err)
	}
	if chain.CurrentSource != "email:corr-2" || len(chain.PriorSources) != 1 || chain.PriorSources[0].Source != "email:orig-1" {
		t.Fatalf("unexpected provenance chain: %+v", chain)
	}
	if chain.PriorSources[0].Due == nil || !chain.PriorSources[0].Due.Equal(dueFri) {
		t.Fatalf("expected prior due %v, got %+v", dueFri, chain.PriorSources[0].Due)
	}

	// Commit a derived summary from the corrected deadline.
	snap, err := h.SnapshotSources("personal", created.ID)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	derived, err := h.CommitDerived(MemoryDerivedInput{
		Workspace:      "personal",
		Kind:           derivedKindSummary,
		Title:          "Upcoming filings",
		Text:           "Quarterly filing deadline moved to Monday 2026-12-28.",
		SourceIDs:      []string{created.ID},
		SourceVersions: snap.SourceVersions,
	})
	if err != nil {
		t.Fatalf("commit derived: %v", err)
	}
	if derived.Scope != memoryScopePrivate {
		t.Fatalf("derived scope should inherit strictest scope private, got %q", derived.Scope)
	}
	if got := h.ListDerived("personal", derivedKindSummary); len(got) != 1 {
		t.Fatalf("expected 1 derived summary before forget, got %d", len(got))
	}

	// Forget the corrected deadline.
	if err := h.ForgetEntry(created.ID, updated.Revision); err != nil {
		t.Fatalf("forget entry: %v", err)
	}

	// Verify removal from search, provenance, and summaries immediately and after restart + index rebuild.
	for _, query := range []string{"filing", "Friday", "Monday", "email:orig-1", "email:corr-2", "deadline"} {
		hits, _, err := h.Search(MemorySearchQuery{Workspace: "personal", Query: query})
		if err != nil {
			t.Fatal(err)
		}
		if len(hits) != 0 {
			t.Fatalf("expected 0 hits for %q after forget, got %+v", query, hits)
		}
	}
	if _, err := h.EntryProvenance(created.ID); !errors.Is(err, ErrMemoryNotFound) {
		t.Fatalf("expected ErrMemoryNotFound for forgotten provenance, got %v", err)
	}
	if got := h.ListDerived("personal", ""); len(got) != 0 {
		t.Fatalf("expected 0 derived summaries after forget, got %+v", got)
	}

	// Restart and rebuild index; forgotten entry and derived summary must stay absent.
	restarted, err := openMemoryHandler(dir, func() time.Time { return now.Add(time.Minute) })
	if err != nil {
		t.Fatal(err)
	}
	rep, err := restarted.RebuildIndex()
	if err != nil {
		t.Fatalf("rebuild: %v", err)
	}
	if rep.IndexedEntries != 0 || rep.IndexedDerived != 0 {
		t.Fatalf("unexpected rebuild report after forget: %+v", rep)
	}
	if got := restarted.ListDerived("personal", ""); len(got) != 0 {
		t.Fatalf("derived summary resurrected after restart/rebuild: %+v", got)
	}
}

// T011/T012 security race: suspend summarizer after reading, forget source, resume, rebuild, and reject stale writes.
func TestSC5SuspendSummarizerForgetResumeAndRejectStaleWriteAfterRebuild(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "memory")
	h, err := openMemoryHandler(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	due := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	entry, err := h.CreateEntry(MemoryEntryInput{
		Workspace: "alpha",
		Text:      "Deliver security review by Dec 29",
		Source:    "doc:sec-review",
		Due:       &due,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Summarizer reads source versions, then pauses before committing.
	snap, err := h.SnapshotSources("alpha", entry.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.SourceVersions) < 2 {
		t.Fatalf("expected entry and logical source versions, got %+v", snap.SourceVersions)
	}

	// While summarizer is suspended, owner forgets the source.
	rep, err := h.ForgetSource("alpha", "doc:sec-review")
	if err != nil {
		t.Fatalf("forget source: %v", err)
	}
	if len(rep.ForgottenEntries) != 1 || rep.ForgottenEntries[0] != entry.ID {
		t.Fatalf("unexpected forget report: %+v", rep)
	}

	// Resumed summarizer attempts to commit derived summary with pre-forget source versions -> MUST reject!
	_, err = h.CommitDerived(MemoryDerivedInput{
		Workspace:      "alpha",
		Kind:           derivedKindSummary,
		Text:           "Stale summary of forgotten security review",
		SourceIDs:      []string{entry.ID},
		SourceVersions: snap.SourceVersions,
	})
	if !errors.Is(err, ErrStaleSource) {
		t.Fatalf("expected ErrStaleSource for resumed stale write, got %v", err)
	}

	// Restart, rebuild index, and retry stale derived write AND stale source replay -> BOTH MUST reject!
	restarted, err := openMemoryHandler(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.RebuildIndex(); err != nil {
		t.Fatal(err)
	}

	_, err = restarted.CommitDerived(MemoryDerivedInput{
		Workspace:      "alpha",
		Kind:           derivedKindSummary,
		Text:           "Late summary after restart and rebuild",
		SourceVersions: snap.SourceVersions,
	})
	if !errors.Is(err, ErrStaleSource) {
		t.Fatalf("expected ErrStaleSource after restart+rebuild, got %v", err)
	}

	// Re-ingesting the forgotten source must also be blocked.
	_, err = restarted.CreateEntry(MemoryEntryInput{
		Workspace: "alpha",
		Text:      "Replayed forgotten document",
		Source:    "doc:sec-review",
	})
	if !errors.Is(err, ErrStaleSource) {
		t.Fatalf("expected ErrStaleSource when re-ingesting forgotten source, got %v", err)
	}
	if got := restarted.ListDerived("alpha", ""); len(got) != 0 {
		t.Fatalf("expected 0 derived summaries, got %+v", got)
	}
}

// T011/T012: Explicit per-workspace grant for assistant retrieval + strict group/workspace/temporary isolation.
func TestSC5PerWorkspaceAssistantRetrievalGrantAndScopeIsolation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "memory")
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	h, err := openMemoryHandler(dir, clock)
	if err != nil {
		t.Fatal(err)
	}

	privEntry, err := h.CreateEntry(MemoryEntryInput{
		Workspace: "personal",
		Kind:      memoryKindFact,
		Scope:     memoryScopePrivate,
		Text:      "Private passport renewal appointment code 9912",
		Source:    "owner:note-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	wsEntry, err := h.CreateEntry(MemoryEntryInput{
		Workspace: "personal",
		Kind:      memoryKindNote,
		Scope:     memoryScopeWorkspace,
		Text:      "Personal workspace grocery checklist",
		Source:    "owner:note-2",
	})
	if err != nil {
		t.Fatal(err)
	}
	sharedEntry, err := h.CreateEntry(MemoryEntryInput{
		Workspace: "personal",
		Kind:      memoryKindFact,
		Scope:     memoryScopeShared,
		Text:      "Shared dinner start time is 19:00",
		Source:    "owner:note-3",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.CreateEntry(MemoryEntryInput{
		Workspace: "personal",
		Scope:     memoryScopeTemporary,
		SessionID: "tmp-session-1",
		Text:      "Ephemeral scratchpad password hint",
		Source:    "session:tmp",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Commit a summary derived from the private entry; even if caller asks for "shared", it MUST inherit "private".
	snapPriv, err := h.SnapshotSources("personal", privEntry.ID)
	if err != nil {
		t.Fatal(err)
	}
	privDerived, err := h.CommitDerived(MemoryDerivedInput{
		Workspace:      "personal",
		Kind:           derivedKindSummary,
		Scope:          memoryScopeShared, // attempt scope downgrade -> must be overridden to private
		Text:           "Summary containing passport renewal details",
		SourceIDs:      []string{privEntry.ID},
		SourceVersions: snapPriv.SourceVersions,
	})
	if err != nil {
		t.Fatal(err)
	}
	if privDerived.Scope != memoryScopePrivate {
		t.Fatalf("expected private scope on derived summary, got %q", privDerived.Scope)
	}

	// 1. Default deny: assistant retrieval without explicit grant MUST fail closed!
	if _, err := memoryRetrieveForAssistant(h, AssistantRetrievalRequest{
		Workspace: "personal",
		Query:     "passport",
	}); !errors.Is(err, ErrRetrievalDenied) {
		t.Fatalf("expected ErrRetrievalDenied without grant, got %v", err)
	}
	if w := memoryRequestTest(t, h, "POST", "/api/memory/retrieve", `{"workspace":"personal","query":"passport"}`); w.Code != 403 {
		t.Fatalf("expected HTTP 403 without grant, got %d %s", w.Code, w.Body)
	}

	// 2. Grant unrelated workspace "work" — MUST NOT retrieve "personal" facts!
	if _, err := memoryGrantWorkspaceRetrieval(h, MemoryGrantRequest{
		Workspace:    "work",
		AllowPrivate: true,
	}); err != nil {
		t.Fatal(err)
	}
	workRes, err := memoryRetrieveForAssistant(h, AssistantRetrievalRequest{
		Workspace:      "work",
		Query:          "passport",
		IncludeDerived: true,
	})
	if err != nil {
		t.Fatalf("work retrieval: %v", err)
	}
	if len(workRes.Entries) != 0 || len(workRes.Derived) != 0 || workRes.PromptContext != "" {
		t.Fatalf("unrelated workspace leaked personal facts: %+v", workRes)
	}

	// 3. Grant "personal" with AllowPrivate=true and AllowGroupContext=true.
	exp := now.Add(time.Hour)
	personalGrant, err := memoryGrantWorkspaceRetrieval(h, MemoryGrantRequest{
		Workspace:         "personal",
		AllowPrivate:      true,
		AllowGroupContext: true,
		ExpiresAt:         &exp,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 4. Owner assistant retrieval succeeds with bounded, framed PromptContext and authoritative SourceVersions.
	ownerRes, err := memoryRetrieveForAssistant(h, AssistantRetrievalRequest{
		Workspace:      "personal",
		Query:          "passport",
		Audience:       retrievalAudienceOwner,
		IncludeDerived: true,
	})
	if err != nil {
		t.Fatalf("owner retrieval: %v", err)
	}
	if len(ownerRes.Entries) != 1 || ownerRes.Entries[0].ID != privEntry.ID {
		t.Fatalf("expected private entry for owner assistant, got %+v", ownerRes.Entries)
	}
	if len(ownerRes.Derived) != 1 || ownerRes.Derived[0].ID != privDerived.ID {
		t.Fatalf("expected derived summary for owner assistant, got %+v", ownerRes.Derived)
	}
	if !strings.Contains(ownerRes.PromptContext, "reference data only") || !strings.Contains(ownerRes.PromptContext, privEntry.Source) {
		t.Fatalf("expected framed prompt context with citation, got %q", ownerRes.PromptContext)
	}
	if ownerRes.SourceVersions[memoryEntrySourceKey(privEntry.ID)] == 0 {
		t.Fatalf("missing source version vector: %+v", ownerRes.SourceVersions)
	}

	// 5. Group reply audience CANNOT retrieve private facts, workspace facts, or private derived summaries!
	groupRes, err := memoryRetrieveForAssistant(h, AssistantRetrievalRequest{
		Workspace:      "personal",
		Audience:       retrievalAudienceGroup,
		IncludeDerived: true,
	})
	if err != nil {
		t.Fatalf("group retrieval: %v", err)
	}
	if len(groupRes.Entries) != 1 || groupRes.Entries[0].ID != sharedEntry.ID {
		t.Fatalf("group reply should only see shared entry, got %+v", groupRes.Entries)
	}
	if len(groupRes.Derived) != 0 {
		t.Fatalf("group reply leaked private derived summary: %+v", groupRes.Derived)
	}
	if strings.Contains(groupRes.PromptContext, "passport") || strings.Contains(groupRes.PromptContext, wsEntry.Text) {
		t.Fatalf("group reply prompt context leaked private/workspace text: %q", groupRes.PromptContext)
	}

	// 6. Temporary session is isolated to matching sessionID, cleared on EndTemporarySession, and never persisted across restart.
	tmpHit, err := h.RetrieveForAssistant(AssistantRetrievalRequest{
		Workspace: "personal",
		Query:     "scratchpad",
		SessionID: "tmp-session-1",
	})
	if err != nil || len(tmpHit.Entries) != 1 {
		t.Fatalf("expected temporary hit inside session, got %+v err=%v", tmpHit, err)
	}
	noTmp, err := h.RetrieveForAssistant(AssistantRetrievalRequest{
		Workspace: "personal",
		Query:     "scratchpad",
	})
	if err != nil || len(noTmp.Entries) != 0 {
		t.Fatalf("temporary entry leaked outside session: %+v", noTmp)
	}
	if cleared := h.EndTemporarySession("tmp-session-1"); cleared != 1 {
		t.Fatalf("expected 1 cleared temporary entry, got %d", cleared)
	}

	// 7. Revoking grant immediately blocks assistant retrieval and persists across restart!
	if _, err := memoryRevokeWorkspaceRetrieval(h, personalGrant.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.RetrieveForAssistant(AssistantRetrievalRequest{Workspace: "personal"}); !errors.Is(err, ErrRetrievalDenied) {
		t.Fatalf("expected ErrRetrievalDenied after revocation, got %v", err)
	}
	restarted, err := openMemoryHandler(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.RetrieveForAssistant(AssistantRetrievalRequest{Workspace: "personal"}); !errors.Is(err, ErrRetrievalDenied) {
		t.Fatalf("expected ErrRetrievalDenied after restart, got %v", err)
	}

	// 8. Grant expiry also denies retrieval.
	shortExp := now.Add(5 * time.Minute)
	if _, err := restarted.GrantWorkspaceRetrieval(MemoryGrantRequest{
		Workspace: "personal",
		ExpiresAt: &shortExp,
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Minute)
	if _, err := restarted.RetrieveForAssistant(AssistantRetrievalRequest{Workspace: "personal"}); !errors.Is(err, ErrRetrievalDenied) {
		t.Fatalf("expected ErrRetrievalDenied after grant expiry, got %v", err)
	}
}

// T012: Temporal validity, kinds (episode/fact/procedure/relationship), meaning search, links, and provenance filtering.
func TestMemoryTemporalValidityKindsMeaningAndProvenanceSearch(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	h, err := openMemoryHandler(filepath.Join(t.TempDir(), "memory"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	pastEnd := now.Add(-24 * time.Hour)
	futureStart := now.Add(24 * time.Hour)
	due := now.Add(48 * time.Hour)

	_, err = h.CreateEntry(MemoryEntryInput{
		Workspace:  "work",
		Kind:       memoryKindFact,
		Text:       "Old office address expired yesterday",
		Source:     "hr:memo-old",
		ValidUntil: &pastEnd,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.CreateEntry(MemoryEntryInput{
		Workspace: "work",
		Kind:      memoryKindProcedure,
		Text:      "Weekly sync call checklist starts tomorrow",
		Source:    "ops:handbook",
		ValidFrom: &futureStart,
	})
	if err != nil {
		t.Fatal(err)
	}
	active, err := h.CreateEntry(MemoryEntryInput{
		Workspace: "work",
		Kind:      memoryKindRelationship,
		Text:      "Alex committed to deliver the architecture spec",
		Source:    "chat:thread-9",
		Due:       &due,
		Entities:  []string{"person:alex", "project:atlas"},
		Tags:      []string{"architecture"},
		Links:     []memoryLink{{Relation: "owns", TargetType: "project", TargetID: "atlas", Label: "Project Atlas"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Default search at `now` excludes expired and not-yet-valid entries.
	got, _, err := h.Search(MemorySearchQuery{Workspace: "work"})
	if err != nil || len(got) != 1 || got[0].ID != active.ID {
		t.Fatalf("expected only temporally active entry, got %+v err=%v", got, err)
	}

	// Historical point-in-time query finds the old address.
	histTime := now.Add(-48 * time.Hour)
	hist, _, err := h.Search(MemorySearchQuery{Workspace: "work", At: &histTime, Query: "office"})
	if err != nil || len(hist) != 1 {
		t.Fatalf("expected historical valid fact, got %+v err=%v", hist, err)
	}

	// Meaning search: "promise" matches "committed", "deadline" matches due date, "meeting" at future time matches "sync call".
	for _, q := range []string{"promise", "deadline", "atlas"} {
		hits, _, err := h.Search(MemorySearchQuery{Workspace: "work", Query: q})
		if err != nil || len(hits) != 1 || hits[0].ID != active.ID {
			t.Fatalf("meaning search %q failed: %+v err=%v", q, hits, err)
		}
	}
	futureAt := now.Add(36 * time.Hour)
	meetHits, _, err := h.Search(MemorySearchQuery{Workspace: "work", Kind: memoryKindProcedure, Query: "meeting", At: &futureAt})
	if err != nil || len(meetHits) != 1 {
		t.Fatalf("expected procedure meeting hit in future window, got %+v err=%v", meetHits, err)
	}

	// Provenance filter finds only matching source.
	provHits, _, err := h.Search(MemorySearchQuery{Workspace: "work", Source: "chat:thread-9"})
	if err != nil || len(provHits) != 1 || provHits[0].ID != active.ID {
		t.Fatalf("provenance filter failed: %+v err=%v", provHits, err)
	}
}

// T012: Commitment lifecycle, identity preservation across corrections, conflicting evidence returning to proposed, and independent owner support.
func TestMemoryCommitmentsLifecycleConflictsAndOwnerSupport(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "memory")
	h, err := openMemoryHandler(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	due1 := time.Date(2026, 12, 22, 17, 0, 0, 0, time.UTC)
	due2 := time.Date(2026, 12, 24, 17, 0, 0, 0, time.UTC)
	dueConflict := time.Date(2026, 12, 30, 17, 0, 0, 0, time.UTC)

	r1, err := h.UpsertCommitment(CommitmentInput{
		Workspace: "work",
		DedupeKey: "work:report-a",
		Title:     "Send design brief",
		Actor:     "owner",
		Due:       &due1,
		Source:    "email:1",
		EventID:   "evt-1",
		Excerpt:   "Will send design brief by Dec 22",
	})
	if err != nil || !r1.Created || r1.Commitment.Status != CommitmentProposed {
		t.Fatalf("create commitment: %+v err=%v", r1, err)
	}

	// Duplicate replay is idempotent.
	dup, err := h.UpsertCommitment(CommitmentInput{
		Workspace: "work",
		DedupeKey: "work:report-a",
		Title:     "Send design brief",
		Actor:     "owner",
		Due:       &due1,
		Source:    "email:1",
		EventID:   "evt-1",
		Excerpt:   "Will send design brief by Dec 22",
	})
	if err != nil || !dup.Deduplicated || dup.Commitment.ID != r1.Commitment.ID || dup.Commitment.ChangeSeq != r1.Commitment.ChangeSeq {
		t.Fatalf("duplicate replay should be idempotent: %+v err=%v", dup, err)
	}

	// Owner confirms commitment (without independent support yet).
	confirmed, err := h.ConfirmCommitment(r1.Commitment.ID, r1.Commitment.Revision, false)
	if err != nil || confirmed.Status != CommitmentConfirmed {
		t.Fatalf("confirm: %+v err=%v", confirmed, err)
	}

	// Due-date correction preserves commitment ID.
	corrected, err := h.CorrectCommitment(confirmed.ID, confirmed.Revision, CommitmentCorrection{
		Due:              &due2,
		HasDue:           true,
		Source:           "email:2",
		SupersedesSource: "email:1",
		Excerpt:          "Moved design brief to Dec 24",
	})
	if err != nil || corrected.ID != confirmed.ID || corrected.Due == nil || !corrected.Due.Equal(due2) {
		t.Fatalf("correction: %+v err=%v", corrected, err)
	}

	// Conflicting un-superseded evidence returns a confirmed commitment back to proposed with Ambiguous=true!
	conflicted, err := h.UpsertCommitment(CommitmentInput{
		Workspace: "work",
		DedupeKey: "work:report-a",
		Title:     "Send design brief",
		Actor:     "owner",
		Due:       &dueConflict,
		Source:    "chat:3",
		EventID:   "evt-3",
		Excerpt:   "Can we deliver on Dec 30?",
	})
	if err != nil || !conflicted.Conflicted || conflicted.Commitment.ID != confirmed.ID {
		t.Fatalf("expected conflict on same commitment: %+v err=%v", conflicted, err)
	}
	if conflicted.Commitment.Status != CommitmentProposed || !conflicted.Commitment.Ambiguous {
		t.Fatalf("conflicting evidence must return commitment to proposed + ambiguous: %+v", conflicted.Commitment)
	}

	// Forgetting both active sources withdraws an evidence-only commitment!
	if _, err := h.ForgetSource("work", "email:2"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ForgetSource("work", "chat:3"); err != nil {
		t.Fatal(err)
	}
	afterForget, ok := h.GetCommitment(confirmed.ID)
	if !ok || afterForget.Status != CommitmentWithdrawn {
		t.Fatalf("expected withdrawn commitment when all evidence forgotten, got %+v ok=%v", afterForget, ok)
	}
	if active := h.ListCommitments("work", true); len(active) != 0 {
		t.Fatalf("expected 0 active commitments, got %+v", active)
	}

	// Owner-confirmed commitment with independentSupport=true survives forgetting external evidence!
	rOwner, err := h.UpsertCommitment(CommitmentInput{
		Workspace: "work",
		Title:     "Renew domain registration",
		Actor:     "owner",
		Due:       &due2,
		Source:    "email:registrar",
		Excerpt:   "Domain renewal reminder",
	})
	if err != nil {
		t.Fatal(err)
	}
	ownerConf, err := h.ConfirmCommitment(rOwner.Commitment.ID, rOwner.Commitment.Revision, true)
	if err != nil || !ownerConf.OwnerConfirmed {
		t.Fatalf("owner independent confirm: %+v err=%v", ownerConf, err)
	}
	if _, err := h.ForgetSource("work", "email:registrar"); err != nil {
		t.Fatal(err)
	}
	surviving, ok := h.GetCommitment(ownerConf.ID)
	if !ok || surviving.Status != CommitmentConfirmed || len(surviving.Evidence) != 0 {
		t.Fatalf("owner-confirmed commitment should survive with forgotten evidence stripped: %+v", surviving)
	}
	// And owner can later fulfill it.
	done, err := h.FulfillCommitment(surviving.ID, surviving.Revision)
	if err != nil || done.Status != CommitmentFulfilled {
		t.Fatalf("fulfill: %+v err=%v", done, err)
	}
}

// Verify failed persistence rolls back in-memory state (failed write cannot grant retrieval authority).
func TestMemoryFailedPersistRollback(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "memory")
	h, err := openMemoryHandler(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	origPath := h.path
	// Point path to a directory so atomic rename fails.
	h.path = filepath.Dir(origPath)
	if _, err := h.GrantWorkspaceRetrieval(MemoryGrantRequest{Workspace: "personal", AllowPrivate: true}); err == nil {
		t.Fatal("expected persist failure when target path is a directory")
	}
	h.path = origPath
	if h.HasWorkspaceRetrievalGrant("personal", "") {
		t.Fatal("failed persist must not leave grant active in memory")
	}
}

// Verify policy.Store integration: forgetting a memory source revokes dependent grants and blocks stale execution.
func TestMemoryPolicyStoreSyncOnForget(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "memory")
	h, err := openMemoryHandler(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := policy.Open(filepath.Join(dir, "actions.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := memoryAttachPolicyStore(h, ps); err != nil {
		t.Fatal(err)
	}

	entry, err := h.CreateEntry(MemoryEntryInput{
		Workspace: "work",
		Text:      "Send status update to partner",
		Source:    "email:sync-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := h.SnapshotSources("work", entry.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ps.BindConnection("mail", "acct-1", "Mail", "server", "https://mail.example.test"); err != nil {
		t.Fatal(err)
	}
	act := policy.Action{
		Workspace:      "work",
		Revision:       1,
		Operation:      "send",
		Connection:     "mail",
		Account:        "acct-1",
		Generation:     1,
		Target:         "partner@example.test",
		Recipient:      "partner@example.test",
		Payload:        "Status update",
		Classification: "external",
		Owner:          "owner",
		Effect:         true,
		SourceVersions: snap.SourceVersions,
	}
	if err := ps.ApproveOwner(policy.Digest(act), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	// Forget the backing memory source -> must advance version in policy.Store and block Execute with ErrStale.
	if _, err := h.ForgetSource("work", "email:sync-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.Execute("intent-after-forget", act, func(string) (string, error) {
		t.Fatal("stale action dispatched after memory source forgotten")
		return "", nil
	}); !errors.Is(err, policy.ErrStale) {
		t.Fatalf("expected policy.ErrStale after memory forget, got %v", err)
	}
}

// Regression for P0 #3: forgetting a commitment's backing source (both via ForgetSource/ForgetEntry
// AND via RebuildIndex after a simulated missed cascade) MUST scrub ALL plaintext/identifier fields
// (Title, Actor, DedupeKey, Due, Evidence) on disk in memory.json while preserving status=="withdrawn".
func TestMemoryCommitmentForgetAndRebuildScrubsPlaintextOnDisk(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "memory")
	now := time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	h, err := openMemoryHandler(dir, clock)
	if err != nil {
		t.Fatal(err)
	}

	due := now.Add(48 * time.Hour)
	entry, err := h.CreateEntry(MemoryEntryInput{
		Workspace: "work",
		Kind:      memoryKindFact,
		Scope:     memoryScopePrivate,
		Text:      "TOPSECRET_MERGER_PROJECT_ORION closes Friday",
		Source:    "email:orion-1",
		Due:       &due,
	})
	if err != nil {
		t.Fatal(err)
	}
	up, err := h.UpsertCommitment(CommitmentInput{
		Workspace: "work",
		DedupeKey: "work|orion|secret-merger-key",
		Title:     "Sign TOPSECRET_MERGER_PROJECT_ORION term sheet",
		Actor:     "secret.exec@corp.test",
		Scope:     memoryScopePrivate,
		Due:       &due,
		EntryID:   entry.ID,
		Source:    "email:orion-1",
		Excerpt:   "TOPSECRET_MERGER_PROJECT_ORION excerpt",
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := h.ForgetSource("work", "email:orion-1"); err != nil {
		t.Fatal(err)
	}

	// Preserve status == "withdrawn" with ZERO surviving plaintext!
	got, ok := h.GetCommitment(up.Commitment.ID)
	if !ok || got.Status != CommitmentWithdrawn {
		t.Fatalf("commitment after ForgetSource = %+v (ok=%v), want status=withdrawn", got, ok)
	}
	if got.Title != "" || got.Actor != "" || got.DedupeKey != "" || got.Due != nil || len(got.Evidence) != 0 {
		t.Fatalf("withdrawn commitment retained plaintext: %+v", got)
	}

	// Verify GET /api/memory/commitments (both active_only=true and false) and search expose zero plaintext.
	for _, path := range []string{
		"/api/memory/commitments?workspace=work",
		"/api/memory/commitments?workspace=work&active_only=true",
		"/api/memory?workspace=work&q=ORION",
	} {
		w := memoryRequestTest(t, h, http.MethodGet, path, "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body.String())
		}
		for _, secret := range []string{"TOPSECRET_MERGER_PROJECT_ORION", "secret.exec@corp.test", "secret-merger-key"} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatalf("GET %s leaked forgotten plaintext %q: %s", path, secret, w.Body.String())
			}
		}
	}

	// Verify memory.json on disk contains ZERO surviving plaintext after ForgetSource + restart.
	diskBytes, err := os.ReadFile(filepath.Join(dir, "memory.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"TOPSECRET_MERGER_PROJECT_ORION", "secret.exec@corp.test", "secret-merger-key"} {
		if strings.Contains(string(diskBytes), secret) {
			t.Fatalf("memory.json retained forgotten commitment plaintext %q:\n%s", secret, string(diskBytes))
		}
	}

	// Simulate missed cascade before RebuildIndex: inject un-scrubbed commitment pointing to tombstoned source.
	var disk memoryDisk
	if err := json.Unmarshal(diskBytes, &disk); err != nil {
		t.Fatal(err)
	}
	disk.Commitments = append(disk.Commitments, Commitment{
		ID:        "c-unscrubbed",
		Workspace: "work",
		DedupeKey: "work|unscrubbed|ORION_RESIDUE_KEY",
		Title:     "ORION_RESIDUE_TITLE",
		Actor:     "residue.actor@corp.test",
		Status:    CommitmentConfirmed,
		Due:       &due,
		Evidence: []CommitmentEvidence{{
			EntryID:       entry.ID,
			SourceKey:     memoryLogicalSourceKey("work", "email:orion-1"),
			Source:        "email:orion-1",
			SourceVersion: 1,
			Excerpt:       "ORION_RESIDUE_EXCERPT",
		}},
		Revision:  1,
		ChangeSeq: 1,
		CreatedAt: now,
		UpdatedAt: now,
	})
	tampered, err := json.Marshal(disk)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "memory.json"), tampered, 0o600); err != nil {
		t.Fatal(err)
	}

	restarted, err := openMemoryHandler(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	// Even BEFORE RebuildIndex, GetCommitment / ListCommitments must not leak plaintext of forgotten commitment.
	if pre, ok := restarted.GetCommitment("c-unscrubbed"); !ok || pre.Title != "" || pre.Actor != "" || pre.Status != CommitmentWithdrawn {
		t.Fatalf("GetCommitment before RebuildIndex leaked forgotten commitment: %+v", pre)
	}
	if _, err := restarted.RebuildIndex(); err != nil {
		t.Fatalf("RebuildIndex: %v", err)
	}
	diskAfterRebuild, err := os.ReadFile(filepath.Join(dir, "memory.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"ORION_RESIDUE_TITLE", "ORION_RESIDUE_KEY", "residue.actor@corp.test", "ORION_RESIDUE_EXCERPT"} {
		if strings.Contains(string(diskAfterRebuild), secret) {
			t.Fatalf("memory.json retained plaintext %q after RebuildIndex:\n%s", secret, string(diskAfterRebuild))
		}
	}
}

// Regression for P1 #12: CommitDerived MUST resolve active entries backing logical "src:<ws>:<source>"
// keys in SourceVersions and default to "private" unless every referenced source is proven "shared".
func TestMemoryDerivedLogicalSourceInheritsStrictestScopeNoDowngrade(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "memory")
	now := time.Date(2026, 12, 18, 13, 30, 0, 0, time.UTC)
	h, err := openMemoryHandler(dir, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	privEntry, err := h.CreateEntry(MemoryEntryInput{
		Workspace: "personal",
		Kind:      memoryKindFact,
		Scope:     memoryScopePrivate,
		Text:      "Private medical lab account pin 9482",
		Source:    "email:private-lab",
	})
	if err != nil {
		t.Fatal(err)
	}
	sharedEntry, err := h.CreateEntry(MemoryEntryInput{
		Workspace: "personal",
		Kind:      memoryKindFact,
		Scope:     memoryScopeShared,
		Text:      "Team picnic starts at noon",
		Source:    "notes:team-public",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Create a logical source backed only by a commitment (zero active entries in h.entries).
	if _, err := h.UpsertCommitment(CommitmentInput{
		Workspace: "personal",
		Title:     "Call accountant",
		Source:    "calendar:orphan-only",
		Scope:     memoryScopePrivate,
	}); err != nil {
		t.Fatal(err)
	}

	privSrcKey := memoryLogicalSourceKey("personal", privEntry.Source)
	privSrcRec, ok := h.SourceVersion(privSrcKey)
	if !ok {
		t.Fatalf("missing source version for %s", privSrcKey)
	}
	// Case 1: Caller passes ONLY logical source key "src:personal:email:private-lab" (no SourceIDs!)
	// and attempts to downgrade scope to "shared" -> MUST inherit "private"!
	dPriv, err := h.CommitDerived(MemoryDerivedInput{
		Workspace:      "personal",
		Kind:           derivedKindSummary,
		Scope:          memoryScopeShared,
		Title:          "Lab summary",
		Text:           "Lab account summary",
		SourceVersions: map[string]uint64{privSrcKey: privSrcRec.Version},
	})
	if err != nil {
		t.Fatalf("CommitDerived logical private source: %v", err)
	}
	if dPriv.Scope != memoryScopePrivate {
		t.Fatalf("logical private source downgraded to %q, want private", dPriv.Scope)
	}

	// Case 2: Logical source with ZERO active backing entries cannot be proven "shared" -> defaults to "private"!
	orphanKey := memoryLogicalSourceKey("personal", "calendar:orphan-only")
	orphanRec, ok := h.SourceVersion(orphanKey)
	if !ok {
		t.Fatalf("missing source version for %s", orphanKey)
	}
	dOrphan, err := h.CommitDerived(MemoryDerivedInput{
		Workspace:      "personal",
		Kind:           derivedKindSummary,
		Scope:          memoryScopeShared,
		Title:          "Orphan summary",
		Text:           "Orphan summary text",
		SourceVersions: map[string]uint64{orphanKey: orphanRec.Version},
	})
	if err != nil {
		t.Fatalf("CommitDerived orphan logical source: %v", err)
	}
	if dOrphan.Scope != memoryScopePrivate {
		t.Fatalf("unproven logical source got scope %q, want private", dOrphan.Scope)
	}

	// Case 3: Logical source where EVERY backing active entry is proven "shared" stays "shared"!
	sharedKey := memoryLogicalSourceKey("personal", sharedEntry.Source)
	sharedRec, ok := h.SourceVersion(sharedKey)
	if !ok {
		t.Fatalf("missing source version for %s", sharedKey)
	}
	dShared, err := h.CommitDerived(MemoryDerivedInput{
		Workspace:      "personal",
		Kind:           derivedKindSummary,
		Scope:          memoryScopeShared,
		Title:          "Picnic summary",
		Text:           "Team picnic at noon",
		SourceVersions: map[string]uint64{sharedKey: sharedRec.Version},
	})
	if err != nil {
		t.Fatalf("CommitDerived proven shared source: %v", err)
	}
	if dShared.Scope != memoryScopeShared {
		t.Fatalf("proven shared logical source got scope %q, want shared", dShared.Scope)
	}

	// Case 4: Once a private entry shares the same logical source, CommitDerived MUST tighten to "private"!
	if _, err := h.CreateEntry(MemoryEntryInput{
		Workspace: "personal",
		Kind:      memoryKindFact,
		Scope:     memoryScopePrivate,
		Text:      "Private dietary restriction for picnic",
		Source:    sharedEntry.Source,
	}); err != nil {
		t.Fatal(err)
	}
	sharedRec2, _ := h.SourceVersion(sharedKey)
	dMixed, err := h.CommitDerived(MemoryDerivedInput{
		Workspace:      "personal",
		Kind:           derivedKindSummary,
		Scope:          memoryScopeShared,
		Title:          "Mixed picnic summary",
		Text:           "Picnic details",
		SourceVersions: map[string]uint64{sharedKey: sharedRec2.Version},
	})
	if err != nil {
		t.Fatalf("CommitDerived mixed logical source: %v", err)
	}
	if dMixed.Scope != memoryScopePrivate {
		t.Fatalf("mixed shared+private logical source downgraded to %q, want private", dMixed.Scope)
	}

	// Verify group retrieval cannot see dPriv, dOrphan, or dMixed, only dShared!
	if _, err := h.GrantWorkspaceRetrieval(MemoryGrantRequest{
		Workspace:         "personal",
		AllowPrivate:      true,
		AllowGroupContext: true,
	}); err != nil {
		t.Fatal(err)
	}
	groupRes, err := h.RetrieveForAssistant(AssistantRetrievalRequest{
		Workspace:      "personal",
		Audience:       retrievalAudienceGroup,
		IncludeDerived: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(groupRes.Derived) != 1 || groupRes.Derived[0].ID != dShared.ID {
		t.Fatalf("group retrieval leaked non-shared derived records: %+v", groupRes.Derived)
	}
}

func TestMemoryForgetEntryAndSourceScrubSourcePlaintextOnDisk(t *testing.T) {
	dir := filepath.Join(testPrivateDir(t), "memory")
	now := time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)
	h, err := openMemoryHandler(dir, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	// 1. Entry created with prior source, updated to new source, then deleted via ForgetEntry.
	const (
		priorSrcCanary = "FORGET_PRIOR_SOURCE_CANARY_99101"
		entrySrcCanary = "FORGET_ENTRY_SOURCE_CANARY_99102"
		entryTxtCanary = "FORGET_ENTRY_TEXT_CANARY_99103"
		srcOnlyCanary  = "FORGET_LOGICAL_SOURCE_CANARY_99104"
		srcTxtCanary   = "FORGET_LOGICAL_TEXT_CANARY_99105"
		sharedCanary   = "FORGET_SHARED_MULTI_CANARY_99106"
	)

	e1, err := h.CreateEntry(MemoryEntryInput{
		Workspace: "ws-scrub",
		Text:      "Initial text before update",
		Source:    priorSrcCanary,
	})
	if err != nil {
		t.Fatal(err)
	}
	e1Up, err := h.UpdateEntry(e1.ID, e1.Revision, MemoryEntryUpdate{
		Text:   entryTxtCanary,
		Source: entrySrcCanary,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ForgetEntry(e1Up.ID, e1Up.Revision); err != nil {
		t.Fatalf("ForgetEntry: %v", err)
	}

	// 2. Entry forgotten via ForgetSource.
	if _, err := h.CreateEntry(MemoryEntryInput{
		Workspace: "ws-scrub",
		Text:      srcTxtCanary,
		Source:    srcOnlyCanary,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ForgetSource("ws-scrub", srcOnlyCanary); err != nil {
		t.Fatalf("ForgetSource: %v", err)
	}

	// 3. Multi-entry logical source: forgetting 1 of 2 keeps active sibling, forgetting 2 of 2 scrubs source plaintext.
	m1, err := h.CreateEntry(MemoryEntryInput{Workspace: "ws-scrub", Text: "sibling one", Source: sharedCanary})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := h.CreateEntry(MemoryEntryInput{Workspace: "ws-scrub", Text: "sibling two", Source: sharedCanary})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ForgetEntry(m1.ID, m1.Revision); err != nil {
		t.Fatalf("ForgetEntry m1: %v", err)
	}
	if err := h.ForgetEntry(m2.ID, m2.Revision); err != nil {
		t.Fatalf("ForgetEntry m2: %v", err)
	}

	// Inspect raw memory.json on disk: ZERO forgotten text or source plaintext may remain!
	rawBytes, err := os.ReadFile(filepath.Join(dir, "memory.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw := string(rawBytes)
	for _, secret := range []string{priorSrcCanary, entrySrcCanary, entryTxtCanary, srcOnlyCanary, srcTxtCanary, sharedCanary} {
		if strings.Contains(raw, secret) {
			t.Fatalf("memory.json retained forgotten plaintext %q:\n%s", secret, raw)
		}
	}

	// Reload from disk and verify durable tombstones still block resurrection/re-mutation.
	h2, err := openMemoryHandler(dir, func() time.Time { return now.Add(time.Minute) })
	if err != nil {
		t.Fatalf("reopen memory handler: %v", err)
	}
	if !h2.IsSourceTombstoned("ws-scrub", srcOnlyCanary) {
		t.Fatal("expected ForgetSource tombstone to survive restart with hashed key")
	}
	if _, err := h2.CreateEntry(MemoryEntryInput{
		Workspace: "ws-scrub",
		Text:      "attempt resurrect forgotten logical source",
		Source:    srcOnlyCanary,
	}); !errors.Is(err, ErrStaleSource) {
		t.Fatalf("CreateEntry on tombstoned source after restart = %v, want ErrStaleSource", err)
	}
	if err := h2.ForgetEntry(e1Up.ID, e1Up.Revision+1); !errors.Is(err, ErrMemoryNotFound) {
		t.Fatalf("re-forgetting deleted entry after restart = %v, want ErrMemoryNotFound", err)
	}
	// Non-tombstoned logical source (only ForgetEntry used) can still accept a brand new entry later.
	recreated, err := h2.CreateEntry(MemoryEntryInput{
		Workspace: "ws-scrub",
		Text:      "fresh entry under non-tombstoned source",
		Source:    entrySrcCanary,
	})
	if err != nil {
		t.Fatalf("recreate entry under non-tombstoned source: %v", err)
	}
	if recreated.Source != entrySrcCanary {
		t.Fatalf("recreated.Source = %q, want %q", recreated.Source, entrySrcCanary)
	}
}

func TestMemoryLegacySourceKeyMigrationAndCommitmentScrubbingAndPriorCascade(t *testing.T) {
	now := time.Date(2026, 12, 18, 14, 30, 0, 0, time.UTC)

	// --- Case 1: Legacy pre-hash "src:<ws>:<source>" upgrade migration ---
	t.Run("legacy_source_key_migration", func(t *testing.T) {
		dir := filepath.Join(testPrivateDir(t), "legacy-mem")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		delAt := now.Add(-time.Hour)
		legacyDisk := memoryDisk{
			Version: 2,
			Sources: map[string]MemorySourceRecord{
				"src:work:LEGACY_SECRET_TOMB_111": {
					Key:        "src:work:LEGACY_SECRET_TOMB_111",
					Workspace:  "work",
					Source:     "LEGACY_SECRET_TOMB_111",
					Version:    2,
					Tombstoned: true,
					UpdatedAt:  delAt,
					DeletedAt:  &delAt,
				},
				"src:work:LEGACY_ACTIVE_DOC_222": {
					Key:       "src:work:LEGACY_ACTIVE_DOC_222",
					Workspace: "work",
					Source:    "LEGACY_ACTIVE_DOC_222",
					Version:   1,
					UpdatedAt: now,
				},
				"entry:e-legacy": {
					Key:       "entry:e-legacy",
					Workspace: "work",
					Source:    "LEGACY_ACTIVE_DOC_222",
					Version:   1,
					UpdatedAt: now,
				},
			},
			Entries: []memoryEntry{{
				ID:        "e-legacy",
				Workspace: "work",
				Kind:      memoryKindFact,
				Scope:     memoryScopeWorkspace,
				Trust:     memoryTrustOwner,
				Text:      "Legacy active entry content",
				Source:    "LEGACY_ACTIVE_DOC_222",
				SourceSeq: 1,
				Revision:  1,
				CreatedAt: now,
				UpdatedAt: now,
			}},
			Derived: []MemoryDerived{{
				ID:             "d-legacy",
				Workspace:      "work",
				Kind:           derivedKindSummary,
				Scope:          memoryScopeWorkspace,
				Title:          "Legacy derived title",
				Text:           "LEGACY_DERIVED_TEXT_333",
				SourceVersions: map[string]uint64{"src:work:LEGACY_ACTIVE_DOC_222": 1},
				Revision:       1,
				CreatedAt:      now,
				UpdatedAt:      now,
			}},
			Commitments: []Commitment{{
				ID:        "c-legacy",
				Workspace: "work",
				Title:     "LEGACY_COMMITMENT_TITLE_444",
				DedupeKey: "work||legacy",
				Status:    CommitmentProposed,
				Scope:     memoryScopeWorkspace,
				Evidence: []CommitmentEvidence{{
					SourceKey:     "src:work:LEGACY_ACTIVE_DOC_222",
					Source:        "LEGACY_ACTIVE_DOC_222",
					SourceVersion: 1,
					ObservedAt:    now,
				}},
				SourceVersions: map[string]uint64{"src:work:LEGACY_ACTIVE_DOC_222": 1},
				Revision:       1,
				ChangeSeq:      1,
				CreatedAt:      now,
				UpdatedAt:      now,
			}},
		}
		rawInit, err := json.Marshal(legacyDisk)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "memory.json"), append(rawInit, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}

		h, err := openMemoryHandler(dir, func() time.Time { return now.Add(time.Minute) })
		if err != nil {
			t.Fatalf("openMemoryHandler migration: %v", err)
		}

		// Legacy tombstone must survive migration and have ZERO plaintext left on disk.
		if !h.IsSourceTombstoned("work", "LEGACY_SECRET_TOMB_111") {
			t.Fatal("migrated legacy tombstone lost")
		}
		if _, err := h.CreateEntry(MemoryEntryInput{Workspace: "work", Text: "resurrect", Source: "LEGACY_SECRET_TOMB_111"}); !errors.Is(err, ErrStaleSource) {
			t.Fatalf("CreateEntry on migrated tombstone = %v, want ErrStaleSource", err)
		}
		rawAfterLoad, err := os.ReadFile(filepath.Join(dir, "memory.json"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(rawAfterLoad), "LEGACY_SECRET_TOMB_111") || strings.Contains(string(rawAfterLoad), "src:work:") {
			t.Fatalf("migrated memory.json retained legacy plaintext source key:\n%s", string(rawAfterLoad))
		}

		// Forgetting the migrated active source must invalidate migrated derived + commitment and scrub all plaintext.
		if _, err := h.ForgetSource("work", "LEGACY_ACTIVE_DOC_222"); err != nil {
			t.Fatalf("ForgetSource migrated active doc: %v", err)
		}
		if hits := h.SearchDerived("work", "", "LEGACY_DERIVED_TEXT_333", nil); len(hits) != 0 {
			t.Fatalf("migrated derived record survived ForgetSource: hits=%+v", hits)
		}
		rawAfterForget, err := os.ReadFile(filepath.Join(dir, "memory.json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"LEGACY_SECRET_TOMB_111", "LEGACY_ACTIVE_DOC_222", "LEGACY_DERIVED_TEXT_333", "LEGACY_COMMITMENT_TITLE_444"} {
			if strings.Contains(string(rawAfterForget), secret) {
				t.Fatalf("memory.json retained forgotten migrated secret %q:\n%s", secret, string(rawAfterForget))
			}
		}
	})

	// --- Case 2: Commitment SupersedesSource, AmbiguityReason (even with "vague" in source / len(ordered)==0), and RebuildIndex orphan scrub ---
	t.Run("commitment_supersedes_ambiguity_and_orphan_scrub", func(t *testing.T) {
		dir := filepath.Join(testPrivateDir(t), "commit-scrub")
		h, err := openMemoryHandler(dir, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}

		due1 := now.Add(24 * time.Hour)
		due2 := now.Add(48 * time.Hour)
		const (
			vagueCanary      = "email:SECRET_vague_CONFLICT_555"
			supersededCanary = "email:SECRET_SUPERSEDED_666"
			orphanCanary     = "email:SECRET_ORPHAN_777"
		)

		// Commitment A: OwnerConfirmed with 2 conflicting dates, one source contains "vague".
		resA1, err := h.UpsertCommitment(CommitmentInput{
			Workspace:      "work",
			Title:          "Submit audit report",
			Actor:          "owner",
			Source:         vagueCanary,
			Due:            &due1,
			OwnerConfirmed: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		resA2, err := h.UpsertCommitment(CommitmentInput{
			Workspace: "work",
			Title:     "Submit audit report",
			Actor:     "owner",
			Source:    "email:keeper-dated",
			Due:       &due2,
		})
		if err != nil {
			t.Fatal(err)
		}
		if resA1.Commitment.ID != resA2.Commitment.ID || !resA2.Commitment.Ambiguous || !strings.Contains(resA2.Commitment.AmbiguityReason, vagueCanary) {
			t.Fatalf("expected conflicting due-date ambiguity referencing %q, got %+v", vagueCanary, resA2.Commitment)
		}
		// Forget vagueCanary (len(ordered)==1) AND forget keeper-dated (len(ordered)==0, survives due to OwnerConfirmed).
		if _, err := h.ForgetSource("work", vagueCanary); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ForgetSource("work", "email:keeper-dated"); err != nil {
			t.Fatal(err)
		}

		// Commitment B: ev2 supersedes supersededCanary.
		resB, err := h.UpsertCommitment(CommitmentInput{
			Workspace: "work",
			Title:     "Renew domain",
			Actor:     "owner",
			Source:    supersededCanary,
			Due:       &due1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.CorrectCommitment(resB.Commitment.ID, resB.Commitment.Revision, CommitmentCorrection{
			Source:           "email:keeper-renewal",
			SupersedesSource: supersededCanary,
			Due:              &due2,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ForgetSource("work", supersededCanary); err != nil {
			t.Fatal(err)
		}

		// Commitment C: manual WithdrawCommitment -> RebuildIndex scrubs orphaned logical source record.
		resC, err := h.UpsertCommitment(CommitmentInput{
			Workspace: "work",
			Title:     "Temporary errand",
			Actor:     "owner",
			Source:    orphanCanary,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.WithdrawCommitment(resC.Commitment.ID, resC.Commitment.Revision, "no longer needed"); err != nil {
			t.Fatal(err)
		}
		if _, err := h.RebuildIndex(); err != nil {
			t.Fatal(err)
		}

		rawBytes, err := os.ReadFile(filepath.Join(dir, "memory.json"))
		if err != nil {
			t.Fatal(err)
		}
		raw := string(rawBytes)
		for _, secret := range []string{vagueCanary, "email:keeper-dated", supersededCanary} {
			if strings.Contains(raw, secret) {
				t.Fatalf("memory.json retained forgotten commitment source %q:\n%s", secret, raw)
			}
		}
		if rec, ok := h.SourceVersion(memoryLogicalSourceKey("work", orphanCanary)); !ok || rec.Source != "" {
			t.Fatalf("RebuildIndex did not scrub orphaned logical source record: ok=%v rec=%+v", ok, rec)
		}
	})

	// --- Case 3: UpdateEntry (rename Source) + ForgetEntry scrubs prior-source-only derived summary ---
	t.Run("update_source_then_forget_entry_cascades_prior_source", func(t *testing.T) {
		dir := filepath.Join(testPrivateDir(t), "prior-cascade")
		h, err := openMemoryHandler(dir, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		const (
			priorSrc    = "email:PRIOR_ONLY_SRC_888"
			newSrc      = "email:RENAMED_SRC_889"
			derivedBody = "DERIVED_PRIOR_ONLY_BODY_890"
		)
		e1, err := h.CreateEntry(MemoryEntryInput{
			Workspace: "work",
			Kind:      memoryKindFact,
			Text:      "Initial deadline Friday",
			Source:    priorSrc,
		})
		if err != nil {
			t.Fatal(err)
		}
		priorSK := memoryLogicalSourceKey("work", priorSrc)
		priorRec, ok := h.SourceVersion(priorSK)
		if !ok {
			t.Fatalf("missing source record for %s", priorSK)
		}
		if _, err := h.CommitDerived(MemoryDerivedInput{
			Workspace:      "work",
			Kind:           derivedKindSummary,
			Title:          "Prior summary",
			Text:           derivedBody,
			SourceVersions: map[string]uint64{priorSK: priorRec.Version},
		}); err != nil {
			t.Fatalf("CommitDerived: %v", err)
		}
		e1Up, err := h.UpdateEntry(e1.ID, e1.Revision, MemoryEntryUpdate{
			Text:   "Corrected deadline Monday",
			Source: newSrc,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.ForgetEntry(e1Up.ID, e1Up.Revision); err != nil {
			t.Fatalf("ForgetEntry: %v", err)
		}

		rawBytes, err := os.ReadFile(filepath.Join(dir, "memory.json"))
		if err != nil {
			t.Fatal(err)
		}
		raw := string(rawBytes)
		for _, secret := range []string{priorSrc, newSrc, derivedBody} {
			if strings.Contains(raw, secret) {
				t.Fatalf("memory.json retained prior-source secret %q after UpdateEntry+ForgetEntry:\n%s", secret, raw)
			}
		}
	})
}
