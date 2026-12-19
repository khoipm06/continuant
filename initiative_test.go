package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/khoipm06/continuant/policy"
)

// T013 / SC-6: Replay duplicate emails and a deadline change -> one updated obligation with citations,
// flag ambiguity, suppress routine alerts during focus, and never send a draft outside policy.
func TestSC6DuplicateEmailsDeadlineChangeAmbiguityFocusSuppressionAndPolicyDraft(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	h, err := openMemoryHandler(dir, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	initEngine, ok := memoryInitiative(h)
	if !ok {
		t.Fatal("expected initiative engine bound to memory handler")
	}

	// Enable focus mode so routine alerts are suppressed.
	if err := initEngine.SetAttention(AttentionState{
		FocusMode:             true,
		Available:             false,
		QuietHoursEnabled:     true,
		QuietStartHour:        22,
		QuietEndHour:          7,
		Timezone:              "UTC",
		LockScreenShowPrivate: false,
	}); err != nil {
		t.Fatal(err)
	}

	dueFri := time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC)
	dueMon := time.Date(2026, 12, 28, 17, 0, 0, 0, time.UTC)
	dueWed := time.Date(2026, 12, 30, 17, 0, 0, 0, time.UTC)

	email1 := InitiativeEvent{
		EventID:    "mail-101",
		Workspace:  "work",
		Source:     "email:101",
		SourceType: "email",
		Actor:      "owner",
		Subject:    "Project Aurora report",
		Text:       "I will submit the Project Aurora report by 2026-12-25.",
		Due:        &dueFri,
		Urgency:    UrgencyNormal,
		DraftReply: "Acknowledged, I will send the Project Aurora report by Dec 25.",
		Recipient:  "partner@example.test",
	}
	r1, err := initEngine.IngestEvent(email1)
	if err != nil {
		t.Fatalf("ingest email1: %v", err)
	}
	if r1.Deduplicated || r1.Commitment == nil || r1.Task == nil || r1.Draft == nil || r1.Notification == nil {
		t.Fatalf("unexpected ingest1 result: %+v", r1)
	}
	if r1.Notification.Route != RouteDigest || r1.Notification.Status != "digest_pending" {
		t.Fatalf("routine alert must be suppressed to digest during focus: %+v", r1.Notification)
	}
	if r1.Draft.Status != DraftStatusHeld {
		t.Fatalf("draft must remain held, got %q", r1.Draft.Status)
	}

	// Replay duplicate email (with same EventID AND without EventID) -> strictly deduplicated!
	dup1, err := initEngine.IngestEvent(email1)
	if err != nil || !dup1.Deduplicated || dup1.Commitment == nil || dup1.Commitment.ID != r1.Commitment.ID {
		t.Fatalf("duplicate email replay with EventID: %+v err=%v", dup1, err)
	}
	email1NoID := email1
	email1NoID.EventID = ""
	dup2, err := initEngine.IngestEvent(email1NoID)
	if err != nil || !dup2.Deduplicated || dup2.Commitment == nil || dup2.Commitment.ID != r1.Commitment.ID {
		t.Fatalf("duplicate email replay without EventID: %+v err=%v", dup2, err)
	}

	// Deadline change email -> updates the SAME obligation identity with new due date and citations!
	r2, err := initEngine.IngestEvent(InitiativeEvent{
		EventID:          "mail-102",
		Workspace:        "work",
		Source:           "email:102",
		SourceType:       "email",
		Actor:            "owner",
		Subject:          "Re: Project Aurora report",
		Text:             "Deadline changed: the Project Aurora report is now due 2026-12-28.",
		Due:              &dueMon,
		Urgency:          UrgencyNormal,
		SupersedesSource: "email:101",
	})
	if err != nil {
		t.Fatalf("ingest email2: %v", err)
	}
	if r2.Commitment == nil || r2.Commitment.ID != r1.Commitment.ID {
		t.Fatalf("deadline change must preserve commitment ID %s, got %+v", r1.Commitment.ID, r2.Commitment)
	}
	if r2.Commitment.Due == nil || !r2.Commitment.Due.Equal(dueMon) {
		t.Fatalf("expected updated due %v, got %+v", dueMon, r2.Commitment.Due)
	}
	if len(r2.Commitment.Evidence) != 2 {
		t.Fatalf("expected both citations recorded, got %+v", r2.Commitment.Evidence)
	}
	if all := h.ListCommitments("work", true); len(all) != 1 {
		t.Fatalf("expected exactly 1 active obligation, got %d: %+v", len(all), all)
	}
	if tasks := initEngine.ListTasks("work"); len(tasks) != 1 || !tasks[0].Reversible {
		t.Fatalf("expected 1 reversible task, got %+v", tasks)
	}

	// Conflicting / ambiguous email arrives -> flags ambiguity and keeps commitment in proposed!
	r3, err := initEngine.IngestEvent(InitiativeEvent{
		EventID:    "mail-103",
		Workspace:  "work",
		Source:     "email:103",
		SourceType: "email",
		Actor:      "owner",
		Subject:    "Re: Project Aurora report",
		Text:       "Maybe aim for 2026-12-30 or sometime next week?",
		Due:        &dueWed,
	})
	if err != nil {
		t.Fatalf("ingest email3: %v", err)
	}
	if r3.Commitment == nil || r3.Commitment.ID != r1.Commitment.ID || !r3.Commitment.Ambiguous || r3.Commitment.Status != CommitmentProposed {
		t.Fatalf("expected same obligation flagged ambiguous & proposed, got %+v", r3.Commitment)
	}

	// Draft MUST NEVER send without attached policy store.
	dispatches := 0
	if _, err := initEngine.SendDraft(r1.Draft.ID, "send-1", "mail", "acct-1", 1, func(string) (string, error) {
		dispatches++
		return "sent", nil
	}); !errors.Is(err, policy.ErrDenied) {
		t.Fatalf("expected ErrDenied without policy store, got %v", err)
	}

	// Attach policy store -> STILL MUST NOT send without exact owner approval!
	ps, err := policy.Open(filepath.Join(dir, "actions.json"))
	if err != nil {
		t.Fatal(err)
	}
	ps.SetClock(func() time.Time { return now })
	if _, err := ps.BindConnection("mail", "acct-1", "Work Mail", "server", "https://mail.example.test"); err != nil {
		t.Fatal(err)
	}
	h.AttachPolicyStore(ps)

	if _, err := initEngine.SendDraft(r1.Draft.ID, "send-1", "mail", "acct-1", 1, func(string) (string, error) {
		dispatches++
		return "sent", nil
	}); !errors.Is(err, policy.ErrApprovalRequired) {
		t.Fatalf("expected ErrApprovalRequired without owner approval, got %v", err)
	}
	if dispatches != 0 {
		t.Fatalf("draft dispatched outside policy (%d times)", dispatches)
	}

	// Owner approves exact draft action -> dispatches once!
	_, dig, err := initEngine.DraftPolicyAction(r1.Draft.ID, "mail", "acct-1", 1)
	if err != nil {
		t.Fatalf("draft action: %v", err)
	}
	if err := ps.ApproveOwner(dig, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	receipt, err := initEngine.SendDraft(r1.Draft.ID, "send-1", "mail", "acct-1", 1, func(string) (string, error) {
		dispatches++
		return "remote-msg-42", nil
	})
	if err != nil || receipt.Status != "completed" || dispatches != 1 {
		t.Fatalf("approved draft send failed: receipt=%+v err=%v dispatches=%d", receipt, err, dispatches)
	}

	// Reversible task can be reverted cleanly.
	reverted, err := initEngine.RevertTask(r1.Task.ID)
	if err != nil || reverted.Status != "reverted" || reverted.RevertedAt == nil {
		t.Fatalf("revert task: %+v err=%v", reverted, err)
	}
}

// Verify that after owner approval, forgetting the draft's source OR replacing the connection generation blocks dispatch!
func TestSC6DraftBlockedAfterApprovalOnSourceForgetOrConnectionReplace(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	h, err := openMemoryHandler(dir, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	ps, err := policy.Open(filepath.Join(dir, "actions.json"))
	if err != nil {
		t.Fatal(err)
	}
	ps.SetClock(func() time.Time { return now })
	if _, err := ps.BindConnection("mail", "acct-1", "Mail", "server", "https://mail.example.test"); err != nil {
		t.Fatal(err)
	}
	h.AttachPolicyStore(ps)
	ie := h.Initiative()

	// Case 1: Forget source after approval -> draft invalidated and SendDraft fails closed with ErrStaleSource.
	ing1, err := ie.IngestEvent(InitiativeEvent{
		EventID:    "dr-forget-1",
		Workspace:  "work",
		Source:     "email:dr-1",
		Subject:    "Vendor quote",
		Text:       "I will reply to the vendor quote by 2026-12-23.",
		DraftReply: "Please send updated invoice.",
		Recipient:  "vendor@example.test",
	})
	if err != nil || ing1.Draft == nil {
		t.Fatalf("ingest dr-1: %+v err=%v", ing1, err)
	}
	_, dig1, err := ie.DraftPolicyAction(ing1.Draft.ID, "mail", "acct-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.ApproveOwner(dig1, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ForgetSource("work", "email:dr-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := ie.SendDraft(ing1.Draft.ID, "send-dr-1", "mail", "acct-1", 1, func(string) (string, error) {
		t.Fatal("draft dispatched after source forgotten")
		return "", nil
	}); !errors.Is(err, ErrStaleSource) {
		t.Fatalf("expected ErrStaleSource after source forget, got %v", err)
	}

	// Case 2: Connection account replaced after approval -> SendDraft fails closed with policy.ErrStale!
	ing2, err := ie.IngestEvent(InitiativeEvent{
		EventID:    "dr-conn-2",
		Workspace:  "work",
		Source:     "email:dr-2",
		Subject:    "Schedule confirmation",
		Text:       "I will confirm the schedule by 2026-12-24.",
		DraftReply: "Confirmed for Dec 24.",
		Recipient:  "lead@example.test",
	})
	if err != nil || ing2.Draft == nil {
		t.Fatalf("ingest dr-2: %+v err=%v", ing2, err)
	}
	_, dig2, err := ie.DraftPolicyAction(ing2.Draft.ID, "mail", "acct-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.ApproveOwner(dig2, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ps.ReplaceConnection("mail", "acct-2", "Mail", "server", "https://mail.example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := ie.SendDraft(ing2.Draft.ID, "send-dr-2", "mail", "acct-1", 1, func(string) (string, error) {
		t.Fatal("draft dispatched after connection replaced")
		return "", nil
	}); !errors.Is(err, policy.ErrStale) {
		t.Fatalf("expected policy.ErrStale after connection replace, got %v", err)
	}
}

// Failure Acceptance SC-5/6 + T014:
// Pause a summary and digest after reading a corrected promise. Forget its only source, resume and rebuild.
// Verify NO surviving summary, active reminder, search hit, or digest delivery (including across restart & simulated missed invalidation).
func TestSC56PauseSummaryAndDigestForgetSoleSourceResumeAndRebuild(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	h, err := openMemoryHandler(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	initEngine := h.Initiative()

	due1 := time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC)
	due2 := time.Date(2026, 12, 28, 17, 0, 0, 0, time.UTC)

	// 1. Ingest promise from its sole source, replay duplicate, and apply correction on the same entry/source.
	ing1, err := initEngine.IngestEvent(InitiativeEvent{
		EventID:   "solo-1",
		Workspace: "alpha",
		Source:    "email:solo-thread",
		Subject:   "Quarterly budget promise",
		Text:      "I promise to send the quarterly budget by 2026-12-25.",
		Due:       &due1,
	})
	if err != nil || ing1.Commitment == nil {
		t.Fatalf("ingest solo-1: %+v err=%v", ing1, err)
	}
	// Duplicate replay -> one obligation.
	if dup, err := initEngine.IngestEvent(InitiativeEvent{
		EventID:   "solo-1",
		Workspace: "alpha",
		Source:    "email:solo-thread",
		Subject:   "Quarterly budget promise",
		Text:      "I promise to send the quarterly budget by 2026-12-25.",
		Due:       &due1,
	}); err != nil || !dup.Deduplicated {
		t.Fatalf("expected duplicate replay deduped: %+v err=%v", dup, err)
	}
	// Correct the entry's deadline in place (still same sole source "email:solo-thread").
	if _, err := h.UpdateEntry(ing1.EntryID, 1, MemoryEntryUpdate{
		Text:   "I promise to send the quarterly budget by 2026-12-28.",
		HasDue: true,
		Due:    &due2,
	}); err != nil {
		t.Fatalf("correct promise entry: %v", err)
	}

	// Verify commitment reflects the corrected deadline with 1 active obligation.
	active := h.ListCommitments("alpha", true)
	if len(active) != 1 || active[0].Due == nil || !active[0].Due.Equal(due2) {
		t.Fatalf("expected 1 updated obligation with due %v, got %+v", due2, active)
	}

	// 2. Start a summarizer (snapshot source versions) AND prepare a proactive digest, then PAUSE both!
	summarySnap, err := h.SnapshotSources("alpha", ing1.EntryID)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := initEngine.PrepareDigest(DigestPrepareRequest{
		Workspace: "alpha",
		Kind:      "morning_digest",
	})
	if err != nil || len(digest.Items) != 1 {
		t.Fatalf("prepare digest: %+v err=%v", digest, err)
	}
	pausedDigest, err := initEngine.PauseDigest(digest.ID)
	if err != nil || pausedDigest.Status != DigestPaused {
		t.Fatalf("pause digest: %+v err=%v", pausedDigest, err)
	}

	// Save a copy of initiative.json BEFORE forget so we can also prove pre-delivery rejection if crash skipped eager callback!
	preForgetInitBytes, err := os.ReadFile(filepath.Join(dir, "initiative.json"))
	if err != nil {
		t.Fatal(err)
	}

	// 3. Forget the promise's ONLY source while summary and digest are paused!
	fRep, err := h.ForgetSource("alpha", "email:solo-thread")
	if err != nil {
		t.Fatalf("forget sole source: %v", err)
	}
	if len(fRep.ForgottenEntries) != 1 || len(fRep.WithdrawnCommitments) != 1 {
		t.Fatalf("expected entry forgotten & commitment withdrawn, got %+v", fRep)
	}

	// 4. Resume summary commit -> MUST reject with ErrStaleSource!
	if _, err := h.CommitDerived(MemoryDerivedInput{
		Workspace:      "alpha",
		Kind:           derivedKindSummary,
		Title:          "Budget summary",
		Text:           "Send quarterly budget by 2026-12-28.",
		SourceIDs:      []string{ing1.EntryID},
		SourceVersions: summarySnap.SourceVersions,
	}); !errors.Is(err, ErrStaleSource) {
		t.Fatalf("resumed summary commit must fail with ErrStaleSource, got %v", err)
	}

	// 5. Resume paused digest delivery -> MUST reject with ErrStaleSource and ZERO deliveries!
	deliverCalls := 0
	if _, err := initEngine.ResumeAndDeliverDigest(pausedDigest.ID, func(ProactiveDigest) error {
		deliverCalls++
		return nil
	}); !errors.Is(err, ErrStaleSource) {
		t.Fatalf("resumed paused digest must fail with ErrStaleSource, got %v", err)
	}
	if deliverCalls != 0 {
		t.Fatalf("stale digest was delivered %d times", deliverCalls)
	}

	// 6. Simulate crash right after memory.json persisted forget (restoring pre-forget initiative.json),
	// restart, and try delivering the stale paused digest -> pre-delivery source-version check MUST still reject it!
	if err := os.WriteFile(filepath.Join(dir, "initiative.json"), preForgetInitBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	restarted, err := openMemoryHandler(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	restartedInit := restarted.Initiative()
	if _, err := restartedInit.ResumeAndDeliverDigest(pausedDigest.ID, func(ProactiveDigest) error {
		deliverCalls++
		return nil
	}); !errors.Is(err, ErrStaleSource) {
		t.Fatalf("post-crash pre-delivery check must reject stale digest, got %v", err)
	}
	if deliverCalls != 0 {
		t.Fatalf("post-crash stale digest was delivered %d times", deliverCalls)
	}

	// 7. Rebuild index & digest -> ZERO surviving summary, ZERO active reminders, ZERO search hits, ZERO digest delivery!
	rebuilt, err := restartedInit.RebuildDigest(pausedDigest.ID)
	if err != nil {
		t.Fatalf("rebuild digest: %v", err)
	}
	if rebuilt.Status != DigestSkipped || len(rebuilt.Items) != 0 || rebuilt.SummaryText != "" {
		t.Fatalf("rebuilt digest after forgetting sole source must be empty/skipped: %+v", rebuilt)
	}
	if _, err := restartedInit.DeliverDigest(rebuilt.ID, func(ProactiveDigest) error {
		deliverCalls++
		return nil
	}); !errors.Is(err, ErrDigestEmpty) {
		t.Fatalf("expected ErrDigestEmpty on rebuilt empty digest, got %v", err)
	}
	if deliverCalls != 0 {
		t.Fatalf("empty rebuilt digest delivered %d times", deliverCalls)
	}
	if got := restarted.ListDerived("alpha", ""); len(got) != 0 {
		t.Fatalf("surviving summaries: %+v", got)
	}
	if got := restarted.ListCommitments("alpha", true); len(got) != 0 {
		t.Fatalf("surviving active reminders: %+v", got)
	}
	if hits, _, err := restarted.Search(MemorySearchQuery{Workspace: "alpha", Query: "budget"}); err != nil || len(hits) != 0 {
		t.Fatalf("surviving search hits: %+v err=%v", hits, err)
	}
}

// Failure Acceptance SC-6: critical alerts interrupt, important alerts wait for availability,
// normal items join digest, background items remain searchable. Never expose private text on lock screens by default.
func TestSC6UrgencyTiersQuietHoursAvailabilityAndLockScreenRedaction(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	now := time.Date(2026, 12, 18, 23, 0, 0, 0, time.UTC) // inside quiet hours 22:00..07:00
	clock := func() time.Time { return now }
	h, err := openMemoryHandler(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	ie := h.Initiative()

	if err := ie.SetAttention(AttentionState{
		FocusMode:             false,
		Available:             true,
		QuietHoursEnabled:     true,
		QuietStartHour:        22,
		QuietEndHour:          7,
		Timezone:              "UTC",
		LockScreenShowPrivate: false,
	}); err != nil {
		t.Fatal(err)
	}

	const privateSecret = "Secret account PIN 847291"

	// Critical -> interrupts immediately even during quiet hours, with redacted lock-screen preview!
	crit, err := ie.IngestEvent(InitiativeEvent{
		EventID:   "u-crit",
		Workspace: "personal",
		Source:    "alert:crit",
		Subject:   "Urgent server alert: " + privateSecret,
		Text:      "Critical issue: " + privateSecret,
		Urgency:   UrgencyCritical,
	})
	if err != nil || crit.Notification == nil {
		t.Fatalf("critical ingest: %+v err=%v", crit, err)
	}
	if crit.Notification.Route != RouteInterrupt || crit.Notification.Status != "delivered" {
		t.Fatalf("critical alert must interrupt immediately: %+v", crit.Notification)
	}
	if strings.Contains(crit.Notification.LockScreenPreview, privateSecret) {
		t.Fatalf("lock screen preview leaked private text: %q", crit.Notification.LockScreenPreview)
	}

	// Important -> waits for availability during quiet hours!
	imp, err := ie.IngestEvent(InitiativeEvent{
		EventID:   "u-imp",
		Workspace: "personal",
		Source:    "email:imp",
		Subject:   "Important contract signature",
		Text:      "I will review the contract by 2026-12-20.",
		Urgency:   UrgencyImportant,
	})
	if err != nil || imp.Notification == nil {
		t.Fatalf("important ingest: %+v err=%v", imp, err)
	}
	if imp.Notification.Route != RouteWaitAvailable || imp.Notification.Status != "queued" {
		t.Fatalf("important alert must wait during quiet hours: %+v", imp.Notification)
	}
	if strings.Contains(imp.Notification.LockScreenPreview, "contract") {
		t.Fatalf("lock screen preview leaked private text: %q", imp.Notification.LockScreenPreview)
	}

	// Normal -> joins digest.
	norm, err := ie.IngestEvent(InitiativeEvent{
		EventID:   "u-norm",
		Workspace: "personal",
		Source:    "email:norm",
		Subject:   "Normal reading list",
		Text:      "I will finish the book notes by 2026-12-26.",
		Urgency:   UrgencyNormal,
	})
	if err != nil || norm.Notification == nil || norm.Notification.Route != RouteDigest {
		t.Fatalf("normal item must join digest: %+v err=%v", norm, err)
	}

	// Background -> searchable only, never interrupts or joins digest alerts!
	bg, err := ie.IngestEvent(InitiativeEvent{
		EventID:   "u-bg",
		Workspace: "personal",
		Source:    "feed:bg",
		Subject:   "Background archive note",
		Text:      "Archive telemetry baseline reference 7741.",
		Urgency:   UrgencyBackground,
	})
	if err != nil || bg.Notification == nil || bg.Notification.Route != RouteSearchableOnly {
		t.Fatalf("background item must be searchable only: %+v err=%v", bg, err)
	}
	if hits, _, err := h.Search(MemorySearchQuery{Workspace: "personal", Query: "7741"}); err != nil || len(hits) != 1 {
		t.Fatalf("background item must remain searchable: %+v err=%v", hits, err)
	}

	// Digest prepared for personal excludes background item and redacts lock-screen preview.
	d, err := ie.PrepareDigest(DigestPrepareRequest{Workspace: "personal", Kind: "morning_digest"})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range d.Items {
		if it.Urgency == UrgencyBackground {
			t.Fatalf("background item leaked into proactive digest: %+v", it)
		}
	}
	if strings.Contains(d.LockScreenPreview, "contract") || strings.Contains(d.LockScreenPreview, "book") {
		t.Fatalf("digest lock screen preview leaked private text: %q", d.LockScreenPreview)
	}

	// Tick during quiet hours does NOT deliver queued important alert.
	deliveredNotifs := 0
	if _, err := ie.Tick(now, nil, func(InitiativeNotification) error {
		deliveredNotifs++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if deliveredNotifs != 0 {
		t.Fatalf("queued important alert delivered during quiet hours (%d)", deliveredNotifs)
	}

	// Advance clock outside quiet hours (08:30 UTC) -> queued important alert delivers once!
	now = time.Date(2026, 12, 19, 8, 30, 0, 0, time.UTC)
	tickRes, err := ie.Tick(now, nil, func(n InitiativeNotification) error {
		deliveredNotifs++
		if strings.Contains(n.LockScreenPreview, "contract") {
			t.Errorf("delivered lock screen preview leaked private text: %q", n.LockScreenPreview)
		}
		return nil
	})
	if err != nil || deliveredNotifs != 1 || len(tickRes.DeliveredNotifications) != 1 {
		t.Fatalf("expected 1 delivered important notification at 08:30, got %+v count=%d err=%v", tickRes, deliveredNotifs, err)
	}

	// Another Tick does NOT re-deliver it (deduplicated!).
	if _, err := ie.Tick(now.Add(time.Minute), nil, func(InitiativeNotification) error {
		deliveredNotifs++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if deliveredNotifs != 1 {
		t.Fatalf("important notification delivered twice (%d)", deliveredNotifs)
	}
}

// T014: Combine event hooks, fixed schedules, periodic reviews, notification dedupe, repeated routines, and assumption challenge.
func TestT014FixedSchedulesPeriodicReviewsEventHooksRoutinesAndChallenge(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	now := time.Date(2026, 12, 18, 7, 50, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	h, err := openMemoryHandler(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	ie := h.Initiative()

	hookCalls := 0
	ie.RegisterEventHook(func(evt InitiativeEvent, res InitiativeIngestResult) {
		hookCalls++
	})

	due := time.Date(2026, 12, 22, 17, 0, 0, 0, time.UTC)
	for i := 1; i <= 3; i++ {
		_, err := ie.IngestEvent(InitiativeEvent{
			EventID:    "rt-" + string(rune('0'+i)),
			Workspace:  "work",
			Source:     "log:routine-" + string(rune('0'+i)),
			Subject:    "Weekly expense check",
			Text:       "Completed weekly expense check and submitted summary by 2026-12-22.",
			Due:        &due,
			RoutineKey: "weekly-expense-check",
		})
		if err != nil {
			t.Fatalf("routine ingest %d: %v", i, err)
		}
	}
	if hookCalls != 3 {
		t.Fatalf("expected 3 event hook calls, got %d", hookCalls)
	}
	sugs := ie.ListAutomationSuggestions("work")
	if len(sugs) != 1 || sugs[0].Occurrences != 3 || sugs[0].Status != "suggested" {
		t.Fatalf("expected 1 automation suggestion after 3 occurrences, got %+v", sugs)
	}

	// Challenge an assumption with conflicting date evidence.
	chal, err := ie.ChallengeAssumption("work", "Expense check is due 2026-12-30", "expense")
	if err != nil || !chal.ConflictDetected || len(chal.ConflictingEvidence) == 0 {
		t.Fatalf("expected assumption challenge conflict, got %+v err=%v", chal, err)
	}

	// Configure fixed morning digest (08:00 UTC) and periodic review (every 30m).
	morning, err := ie.UpsertSchedule(InitiativeSchedule{
		Workspace:  "work",
		Name:       "Morning digest",
		Kind:       ScheduleKindFixed,
		DigestKind: "morning_digest",
		Hour:       8,
		Minute:     0,
		Timezone:   "UTC",
		Enabled:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	nextRun := time.Date(2026, 12, 18, 8, 30, 0, 0, time.UTC)
	_, err = ie.UpsertSchedule(InitiativeSchedule{
		Workspace:       "work",
		Name:            "Periodic review",
		Kind:            ScheduleKindPeriodic,
		DigestKind:      "periodic_review",
		IntervalSeconds: 1800,
		Enabled:         true,
		NextRunAt:       &nextRun,
	})
	if err != nil {
		t.Fatal(err)
	}

	wake, ok := ie.NextWakeTime()
	if !ok || !wake.Equal(time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("expected next wake at 08:00 UTC, got %v ok=%v", wake, ok)
	}

	// At 08:00 UTC -> morning digest fires once.
	now = time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	var delivered []ProactiveDigest
	tick1, err := ie.Tick(now, func(d ProactiveDigest) error {
		delivered = append(delivered, d)
		return nil
	}, nil)
	if err != nil || len(tick1.DeliveredDigests) != 1 || tick1.DeliveredDigests[0].ScheduleID != morning.ID {
		t.Fatalf("expected 1 morning digest at 08:00, got %+v err=%v", tick1, err)
	}

	// Restart and tick again at 08:05 UTC -> morning digest MUST NOT double-fire!
	restarted, err := openMemoryHandler(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	now = time.Date(2026, 12, 18, 8, 5, 0, 0, time.UTC)
	tick2, err := restarted.Initiative().Tick(now, func(d ProactiveDigest) error {
		delivered = append(delivered, d)
		return nil
	}, nil)
	if err != nil || len(tick2.DeliveredDigests) != 0 {
		t.Fatalf("morning digest double-fired after restart: %+v err=%v", tick2, err)
	}

	// At 08:30 UTC -> periodic review fires once!
	now = time.Date(2026, 12, 18, 8, 30, 0, 0, time.UTC)
	tick3, err := restarted.Initiative().Tick(now, func(d ProactiveDigest) error {
		delivered = append(delivered, d)
		return nil
	}, nil)
	if err != nil || len(tick3.DeliveredDigests) != 1 || tick3.DeliveredDigests[0].Kind != "periodic_review" {
		t.Fatalf("expected 1 periodic review at 08:30, got %+v err=%v", tick3, err)
	}
	if len(delivered) != 2 {
		t.Fatalf("expected exactly 2 total deliveries (morning + periodic), got %d", len(delivered))
	}

	// Verify initiative.json permissions are 0600.
	if fi, err := os.Stat(filepath.Join(dir, "initiative.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("initiative.json permissions: %v %v", fi, err)
	}
}

// Verify HTTP endpoints for initiative under /api/memory/initiative/... work end-to-end and enforce policy/staleness.
func TestInitiativeHTTPFlow(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	h, err := newMemoryHandler(dir)
	if err != nil {
		t.Fatal(err)
	}

	w := memoryRequestTest(t, h, "POST", "/api/memory/initiative/events", `{"event_id":"http-1","workspace":"alpha","source":"email:http-1","subject":"Launch checklist","text":"I will finish the launch checklist by 2026-12-26.","draft_reply":"Will finish by Dec 26.","recipient":"team@example.test"}`)
	if w.Code != 201 {
		t.Fatalf("ingest HTTP: %d %s", w.Code, w.Body)
	}
	var ing InitiativeIngestResult
	if err := json.Unmarshal(w.Body.Bytes(), &ing); err != nil {
		t.Fatal(err)
	}
	if ing.Draft == nil || ing.Commitment == nil {
		t.Fatalf("expected draft and commitment: %+v", ing)
	}

	// Without a configured real DraftSendFunc, HTTP draft send MUST fail closed with 501 Not Implemented!
	if sendResp := memoryRequestTest(t, h, "POST", "/api/memory/initiative/drafts/"+ing.Draft.ID+"/send", `{"intent_id":"i-unconfigured","connection":"mail","account":"acct-1","generation":1}`); sendResp.Code != 501 {
		t.Fatalf("expected 501 sending draft without configured DraftSendFunc, got %d %s", sendResp.Code, sendResp.Body)
	}

	// With a mock DraftSendFunc configured, sending without policy approval MUST return 403 Forbidden and invoke 0 dispatches!
	ie, ok := memoryInitiative(h)
	if !ok {
		t.Fatal("expected initiative engine")
	}
	mockCalls := 0
	ie.SetDraftSender(func(_ context.Context, key string, dr InitiativeDraft, act policy.Action) (string, error) {
		mockCalls++
		return "mock-remote-" + key, nil
	})
	if sendResp := memoryRequestTest(t, h, "POST", "/api/memory/initiative/drafts/"+ing.Draft.ID+"/send", `{"intent_id":"i1","connection":"mail","account":"acct-1","generation":1}`); sendResp.Code != 403 {
		t.Fatalf("expected 403 sending draft outside policy, got %d %s", sendResp.Code, sendResp.Body)
	}
	if mockCalls != 0 {
		t.Fatalf("mock draft sender called %d times without policy approval", mockCalls)
	}

	// Attach policy store + approve exact draft action -> HTTP draft send dispatches via mock DraftSendFunc (200 OK)!
	ps, err := policy.Open(filepath.Join(dir, "actions.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ps.BindConnection("mail", "acct-1", "Mail", "server", "https://mail.example.test"); err != nil {
		t.Fatal(err)
	}
	memH := h.(*memoryHandler)
	memH.AttachPolicyStore(ps)
	_, draftDig, err := ie.DraftPolicyAction(ing.Draft.ID, "mail", "acct-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.ApproveOwner(draftDig, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	sendOK := memoryRequestTest(t, h, "POST", "/api/memory/initiative/drafts/"+ing.Draft.ID+"/send", `{"intent_id":"i-approved","connection":"mail","account":"acct-1","generation":1}`)
	if sendOK.Code != 200 || mockCalls != 1 || !strings.Contains(sendOK.Body.String(), "mock-remote-i-approved") {
		t.Fatalf("approved HTTP draft send = %d %s (mockCalls=%d)", sendOK.Code, sendOK.Body, mockCalls)
	}

	// Prepare and pause digest via HTTP, forget source via HTTP, then attempt delivery -> 409 Conflict!
	prepResp := memoryRequestTest(t, h, "POST", "/api/memory/initiative/digests/prepare", `{"workspace":"alpha","kind":"morning_digest"}`)
	if prepResp.Code != 201 {
		t.Fatalf("prepare digest HTTP: %d %s", prepResp.Code, prepResp.Body)
	}
	var dig ProactiveDigest
	if err := json.Unmarshal(prepResp.Body.Bytes(), &dig); err != nil {
		t.Fatal(err)
	}
	if pauseResp := memoryRequestTest(t, h, "POST", "/api/memory/initiative/digests/"+dig.ID+"/pause", `{}`); pauseResp.Code != 200 {
		t.Fatalf("pause digest HTTP: %d %s", pauseResp.Code, pauseResp.Body)
	}
	if forgetResp := memoryRequestTest(t, h, "POST", "/api/memory/sources/forget", `{"workspace":"alpha","source":"email:http-1"}`); forgetResp.Code != 200 {
		t.Fatalf("forget source HTTP: %d %s", forgetResp.Code, forgetResp.Body)
	}
	if delResp := memoryRequestTest(t, h, "POST", "/api/memory/initiative/digests/"+dig.ID+"/deliver", `{}`); delResp.Code != 409 {
		t.Fatalf("expected 409 delivering stale digest, got %d %s", delResp.Code, delResp.Body)
	}
}

// Race safety across concurrent memory mutations, assistant retrieval, forgetting, index rebuilds, and digest operations.
func TestMemoryAndInitiativeConcurrentRaceSafety(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	h, err := openMemoryHandler(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	ie := h.Initiative()
	if _, err := h.GrantWorkspaceRetrieval(MemoryGrantRequest{Workspace: "race", AllowPrivate: true}); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			src := "src-" + string(rune('a'+idx))
			res, err := ie.IngestEvent(InitiativeEvent{
				EventID:   "race-" + src,
				Workspace: "race",
				Source:    src,
				Subject:   "Task " + src,
				Text:      "I will deliver task " + src + " by 2026-12-27.",
			})
			if err != nil {
				return
			}
			_, _ = h.RetrieveForAssistant(AssistantRetrievalRequest{
				Workspace:          "race",
				Query:              "deliver",
				IncludeDerived:     true,
				IncludeCommitments: true,
			})
			snap, sErr := h.SnapshotSources("race", res.EntryID)
			if sErr == nil && len(snap.SourceVersions) > 0 {
				_, _ = h.CommitDerived(MemoryDerivedInput{
					Workspace:      "race",
					Kind:           derivedKindSummary,
					Text:           "Summary for " + src,
					SourceIDs:      []string{res.EntryID},
					SourceVersions: snap.SourceVersions,
				})
			}
			d, dErr := ie.PrepareDigest(DigestPrepareRequest{Workspace: "race"})
			if idx%2 == 0 {
				_, _ = h.ForgetSource("race", src)
			}
			if dErr == nil {
				_, _ = ie.DeliverDigest(d.ID, nil)
			}
			_, _ = h.RebuildIndex()
		}()
	}
	wg.Wait()
}

// Regression for P0 #3 & P2 #4:
//   - ForgetSource scrubs routines (Label, Citations, EventIDs, SourceVersions, Count), notifications
//     (including LockScreenPreview), drafts (including Recipient), tasks, and suggestions (including Title/RoutineKey).
//   - Forgotten routine occurrences cannot keep accumulating toward future AutomationSuggestions.
//   - ListDigests writes invalidated digests back into e.digests and persists to initiative.json.
//   - verifyDigestFreshLocked rejects digests containing dismissed or invalidated routine_suggestion items.
func TestInitiativeForgetScrubsRoutinesAndPersistsListDigestsAndSuggestionFreshness(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	now := time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	h, err := openMemoryHandler(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	ie := h.Initiative()

	// Enable LockScreenShowPrivate so LockScreenPreview actually contains private plaintext before forget!
	if err := ie.SetAttention(AttentionState{
		FocusMode:             false,
		Available:             false, // queue important alerts so they are pending too
		Timezone:              "UTC",
		LockScreenShowPrivate: true,
	}); err != nil {
		t.Fatal(err)
	}

	due := time.Date(2026, 12, 24, 17, 0, 0, 0, time.UTC)
	// Ingest 3 routine occurrences from 3 sources to trigger an AutomationSuggestion, plus draft & alert.
	for i := 1; i <= 3; i++ {
		idx := string(rune('0' + i))
		_, err := ie.IngestEvent(InitiativeEvent{
			EventID:    "rt-scrub-" + idx,
			Workspace:  "work",
			Source:     "email:secret-payroll-" + idx,
			Subject:    "SECRET_PAYROLL_WIRE_999 run " + idx,
			Text:       "I will run SECRET_PAYROLL_WIRE_999 batch " + idx + " by 2026-12-24.",
			Due:        &due,
			Urgency:    UrgencyImportant,
			RoutineKey: "secret-payroll-wire",
			DraftReply: "Confirming SECRET_PAYROLL_WIRE_999 batch " + idx,
			Recipient:  "cfo-secret-" + idx + "@corp.test",
		})
		if err != nil {
			t.Fatalf("ingest routine %d: %v", i, err)
		}
	}
	if sugs := ie.ListAutomationSuggestions("work"); len(sugs) != 1 || sugs[0].Occurrences != 3 {
		t.Fatalf("expected 1 suggestion with 3 occurrences, got %+v", sugs)
	}

	// Prepare and pause a digest that includes the commitment + routine_suggestion!
	dig, err := ie.PrepareDigest(DigestPrepareRequest{Workspace: "work", Kind: "morning_digest"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ie.PauseDigest(dig.ID); err != nil {
		t.Fatal(err)
	}

	// Forget ALL 3 secret payroll sources!
	for i := 1; i <= 3; i++ {
		idx := string(rune('0' + i))
		if _, err := h.ForgetSource("work", "email:secret-payroll-"+idx); err != nil {
			t.Fatalf("forget source %d: %v", i, err)
		}
	}
	if _, err := h.RebuildIndex(); err != nil {
		t.Fatal(err)
	}

	// Verify ZERO surviving plaintext in BOTH memory.json and initiative.json!
	memBytes, err := os.ReadFile(filepath.Join(dir, "memory.json"))
	if err != nil {
		t.Fatal(err)
	}
	initBytes, err := os.ReadFile(filepath.Join(dir, "initiative.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		"SECRET_PAYROLL_WIRE_999",
		"cfo-secret-1@corp.test",
		"cfo-secret-2@corp.test",
		"cfo-secret-3@corp.test",
		"secret-payroll-wire",
	} {
		if strings.Contains(string(memBytes), secret) {
			t.Fatalf("memory.json retained forgotten plaintext %q:\n%s", secret, string(memBytes))
		}
		if strings.Contains(string(initBytes), secret) {
			t.Fatalf("initiative.json retained forgotten plaintext %q:\n%s", secret, string(initBytes))
		}
	}

	// Replay a new unrelated routine occurrence with the same routine key:
	// Count MUST start from 0 -> 1 (below threshold 3), so NO AutomationSuggestion may be triggered!
	resReplay, err := ie.IngestEvent(InitiativeEvent{
		EventID:    "rt-fresh-1",
		Workspace:  "work",
		Source:     "email:fresh-payroll-1",
		Subject:    "Fresh payroll routine",
		Text:       "Ran routine check 1",
		RoutineKey: "secret-payroll-wire",
	})
	if err != nil {
		t.Fatal(err)
	}
	if resReplay.AutomationSuggestion != nil {
		t.Fatalf("forgotten routine events caused premature AutomationSuggestion on 1 fresh event: %+v", resReplay.AutomationSuggestion)
	}
	if sugs := ie.ListAutomationSuggestions("work"); len(sugs) != 0 {
		t.Fatalf("expected 0 active suggestions after 1 fresh event, got %+v", sugs)
	}

	// Now test P2 #4 + ListDigests persistence:
	// Trigger a fresh routine suggestion (2 more fresh events -> total 3) with NO commitments,
	// prepare a digest containing ONLY that routine_suggestion, then dismiss the suggestion!
	for i := 2; i <= 3; i++ {
		idx := string(rune('0' + i))
		if _, err := ie.IngestEvent(InitiativeEvent{
			EventID:    "rt-fresh-" + idx,
			Workspace:  "work",
			Source:     "email:fresh-payroll-" + idx,
			Subject:    "Fresh payroll routine",
			Text:       "Ran routine check " + idx,
			RoutineKey: "secret-payroll-wire",
		}); err != nil {
			t.Fatal(err)
		}
	}
	freshSugs := ie.ListAutomationSuggestions("work")
	if len(freshSugs) != 1 {
		t.Fatalf("expected 1 fresh suggestion, got %+v", freshSugs)
	}
	sgDig, err := ie.PrepareDigest(DigestPrepareRequest{Workspace: "work", Kind: "routine_digest"})
	if err != nil {
		t.Fatal(err)
	}
	if len(sgDig.Items) != 1 || sgDig.Items[0].Kind != "routine_suggestion" {
		t.Fatalf("expected digest with 1 routine_suggestion item, got %+v", sgDig.Items)
	}

	// Dismiss the suggestion -> verifyDigestFreshLocked MUST reject sgDig, and ListDigests MUST persist invalidation!
	ie.mu.Lock()
	sg := ie.suggestions[freshSugs[0].ID]
	sg.Status = "dismissed"
	ie.suggestions[sg.ID] = sg
	if err := ie.persistLocked(); err != nil {
		ie.mu.Unlock()
		t.Fatal(err)
	}
	ie.mu.Unlock()

	if _, err := ie.DeliverDigest(sgDig.ID, nil); !errors.Is(err, ErrStaleSource) {
		t.Fatalf("DeliverDigest with dismissed routine_suggestion = %v, want ErrStaleSource", err)
	}

	// Also test ListDigests mutating & persisting a stale prepared digest across restart!
	var disk initiativeDisk
	rawInit, err := os.ReadFile(filepath.Join(dir, "initiative.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawInit, &disk); err != nil {
		t.Fatal(err)
	}
	disk.Digests = append(disk.Digests, ProactiveDigest{
		ID:                "dig-stale-list-persist",
		Workspace:         "work",
		Kind:              "morning_digest",
		Status:            DigestPrepared,
		Items:             []DigestItem{{Kind: "routine_suggestion", RefID: freshSugs[0].ID, Title: "STALE_DIGEST_PLAINTEXT_TOKEN"}},
		SummaryText:       "STALE_DIGEST_PLAINTEXT_TOKEN",
		LockScreenPreview: "STALE_DIGEST_PLAINTEXT_TOKEN",
		PreparedAt:        now,
	})
	rewritten, err := json.Marshal(disk)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "initiative.json"), rewritten, 0o600); err != nil {
		t.Fatal(err)
	}

	restarted1, err := openMemoryHandler(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	digests := restarted1.Initiative().ListDigests("work")
	foundInvalidated := false
	for _, d := range digests {
		if d.ID == "dig-stale-list-persist" {
			if d.Status != DigestInvalidated || d.SummaryText != "" || d.LockScreenPreview != "" || len(d.Items) != 0 {
				t.Fatalf("ListDigests did not invalidate/scrub stale digest: %+v", d)
			}
			foundInvalidated = true
		}
	}
	if !foundInvalidated {
		t.Fatalf("expected dig-stale-list-persist in ListDigests, got %+v", digests)
	}
	// Verify ListDigests persisted the invalidation to disk (zero STALE_DIGEST_PLAINTEXT_TOKEN)!
	persistedAfterList, err := os.ReadFile(filepath.Join(dir, "initiative.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(persistedAfterList), "STALE_DIGEST_PLAINTEXT_TOKEN") {
		t.Fatalf("ListDigests failed to persist scrubbed digest to initiative.json:\n%s", string(persistedAfterList))
	}
	// Reload once more to prove persisted status is DigestInvalidated!
	restarted2, err := openMemoryHandler(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	restarted2.Initiative().mu.Lock()
	persistedDig := restarted2.Initiative().digests["dig-stale-list-persist"]
	restarted2.Initiative().mu.Unlock()
	if persistedDig.Status != DigestInvalidated {
		t.Fatalf("persisted digest status after restart = %q, want invalidated", persistedDig.Status)
	}
}

// Regression for P1 #6: SendDraft fails closed without DraftSendFunc and enforces ps.VerifyEffect
// immediately before remote dispatch.
func TestInitiativeDraftSendFailClosedAndVerifyEffect(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	now := time.Date(2026, 12, 18, 14, 30, 0, 0, time.UTC)
	h, err := openMemoryHandler(dir, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	ps, err := policy.Open(filepath.Join(dir, "actions.json"))
	if err != nil {
		t.Fatal(err)
	}
	ps.SetClock(func() time.Time { return now })
	if _, err := ps.BindConnection("mail", "acct-1", "Mail", "server", "https://mail.example.test"); err != nil {
		t.Fatal(err)
	}
	h.AttachPolicyStore(ps)
	ie := h.Initiative()

	ing, err := ie.IngestEvent(InitiativeEvent{
		EventID:    "ve-1",
		Workspace:  "work",
		Source:     "email:ve-1",
		Subject:    "VerifyEffect draft",
		Text:       "I will send the status report by 2026-12-25.",
		DraftReply: "Status report attached.",
		Recipient:  "lead@example.test",
	})
	if err != nil || ing.Draft == nil {
		t.Fatalf("ingest: %+v err=%v", ing, err)
	}
	_, dig, err := ie.DraftPolicyAction(ing.Draft.ID, "mail", "acct-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.ApproveOwner(dig, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	// Even with valid approval, SendDraft(..., nil) MUST fail closed with ErrDraftSenderNotConfigured!
	if _, err := ie.SendDraft(ing.Draft.ID, "ve-unconfigured", "mail", "acct-1", 1, nil); !errors.Is(err, ErrDraftSenderNotConfigured) {
		t.Fatalf("SendDraft without DraftSendFunc = %v, want ErrDraftSenderNotConfigured", err)
	}

	called := 0
	ie.SetDraftSender(func(_ context.Context, key string, dr InitiativeDraft, act policy.Action) (string, error) {
		called++
		return "sent-" + key, nil
	})

	// Approved dispatch succeeds via configured DraftSendFunc (and passes ps.VerifyEffect)!
	rec, err := ie.SendDraft(ing.Draft.ID, "ve-ok", "mail", "acct-1", 1, nil)
	if err != nil || rec.Status != "completed" || rec.Outcome != "sent-ve-ok" || called != 1 {
		t.Fatalf("approved SendDraft via DraftSendFunc = receipt=%+v err=%v called=%d", rec, err, called)
	}

	// Second draft: standing grant revoked before send -> blocked and sender is NOT invoked.
	ing2, err := ie.IngestEvent(InitiativeEvent{
		EventID:    "ve-2",
		Workspace:  "work",
		Source:     "email:ve-2",
		Subject:    "VerifyEffect draft 2",
		Text:       "I will send follow-up by 2026-12-26.",
		DraftReply: "Follow-up attached.",
		Recipient:  "lead2@example.test",
	})
	if err != nil || ing2.Draft == nil {
		t.Fatalf("ingest 2: %+v err=%v", ing2, err)
	}
	act2, _, err := ie.DraftPolicyAction(ing2.Draft.ID, "mail", "acct-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.GrantOwner("grant-ve-2", act2); err != nil {
		t.Fatal(err)
	}
	if err := ps.RevokeOwner("grant-ve-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := ie.SendDraft(ing2.Draft.ID, "ve-revoked-grant", "mail", "acct-1", 1, nil); !errors.Is(err, policy.ErrApprovalRequired) {
		t.Fatalf("SendDraft after grant revoked = %v, want policy.ErrApprovalRequired", err)
	}
	if called != 1 {
		t.Fatalf("draft sender called %d times after grant revocation, want 1", called)
	}

	// Third draft: connection revoked after grant -> VerifyEffect/Execute fails closed and sender is NOT invoked.
	if err := ps.GrantOwner("grant-ve-3", act2); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.RevokeConnection("mail"); err != nil {
		t.Fatal(err)
	}
	if _, err := ie.SendDraft(ing2.Draft.ID, "ve-revoked-conn", "mail", "acct-1", 1, nil); !errors.Is(err, policy.ErrRevoked) && !errors.Is(err, policy.ErrStale) {
		t.Fatalf("SendDraft after connection revoked = %v, want ErrRevoked/ErrStale", err)
	}
	if called != 1 {
		t.Fatalf("draft sender called %d times after connection revocation, want 1", called)
	}
}
