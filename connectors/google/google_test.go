package google

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/khoipm06/continuant/documents"
	"github.com/khoipm06/continuant/policy"
)

type syntheticGoogleRunner struct {
	mu            sync.Mutex
	calls         []Invocation
	calendarState map[string][]string // accountID -> created events
	failNext      error
	onRun         func(inv Invocation) (CommandResult, error)
}

func newSyntheticRunner() *syntheticGoogleRunner {
	return &syntheticGoogleRunner{
		calendarState: map[string][]string{},
	}
}

func (r *syntheticGoogleRunner) Run(ctx context.Context, inv Invocation) (CommandResult, error) {
	if err := ctx.Err(); err != nil {
		return CommandResult{}, err
	}
	r.mu.Lock()
	r.calls = append(r.calls, inv)
	failErr := r.failNext
	r.failNext = nil
	cb := r.onRun
	r.mu.Unlock()

	if cb != nil {
		return cb(inv)
	}
	if failErr != nil {
		return CommandResult{}, failErr
	}

	switch inv.Spec.Name {
	case "gmail.get_message":
		payload, _ := json.Marshal(documents.StudyEmail{
			MessageID: "msg-42",
			Subject:   "Algorithms Quiz Prep",
			From:      "ta@school.example",
			Date:      "2026-12-18T08:30:00Z",
			Snippet:   "Review dynamic programming, Dijkstra, and amortized analysis.",
			AccountID: inv.AccountID,
		})
		return CommandResult{Stdout: string(payload)}, nil
	case "calendar.get_event":
		payload, _ := json.Marshal(documents.StudyEvent{
			EventID:     "evt-99",
			CalendarID:  "primary",
			Summary:     "Algorithms Quiz 3",
			Start:       "2026-12-20T15:00:00Z",
			End:         "2026-12-20T16:30:00Z",
			Location:    "Room 204",
			Description: "Bring one reference sheet.",
			AccountID:   inv.AccountID,
		})
		return CommandResult{Stdout: string(payload)}, nil
	case "calendar.create_event":
		r.mu.Lock()
		r.calendarState[inv.AccountID] = append(r.calendarState[inv.AccountID], strings.Join(inv.Args, " "))
		r.mu.Unlock()
		return CommandResult{Stdout: `{"eventId":"evt-created-1","status":"confirmed"}`}, nil
	case "drive.download_file_content":
		dest := flagValue(inv.Args, "destinationPath")
		mimeType := flagValue(inv.Args, "exportMimeType")
		var data []byte
		var err error
		switch mimeType {
		case documents.MimeDOCX:
			data, err = documents.BuildDOCX(documents.DocumentSpec{
				Title:      "Algorithms Study Pack",
				Paragraphs: []string{"Email: Algorithms Quiz Prep", "Event: Algorithms Quiz 3"},
			})
		case documents.MimeXLSX:
			data, err = documents.BuildXLSX(documents.WorkbookSpec{
				Sheets: []documents.SheetSpec{{
					Name: "StudyPlan",
					Rows: []documents.RowSpec{
						{Index: 1, Cells: []documents.CellSpec{{Ref: "A1", Text: "Topic"}, {Ref: "B1", Text: "Minutes"}}},
						{Index: 2, Cells: []documents.CellSpec{{Ref: "A2", Text: "DP"}, {Ref: "B2", Number: "60"}}},
						{Index: 3, Cells: []documents.CellSpec{{Ref: "A3", Text: "Graphs"}, {Ref: "B3", Number: "45"}}},
						{Index: 4, Cells: []documents.CellSpec{{Ref: "A4", Text: "Total"}, {Ref: "B4", Formula: "SUM(B2:B3)", Number: "105"}}},
					},
				}},
			})
		case documents.MimePPTX:
			data, err = documents.BuildPPTX(documents.PresentationSpec{
				Title: "Algorithms Slides",
				Slides: []documents.SlideSpec{
					{Title: "Algorithms Quiz 3", Bullets: []string{"DP", "Dijkstra"}},
					{Title: "Schedule", Bullets: []string{"105 minutes total"}},
				},
			})
		case documents.MimePDF:
			data, err = documents.BuildPDF("Algorithms Study Pack", []string{"Algorithms Quiz Prep", "Algorithms Quiz 3"})
		default:
			return CommandResult{}, errors.New("unsupported mime")
		}
		if err != nil {
			return CommandResult{}, err
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return CommandResult{}, err
		}
		if err := os.WriteFile(dest, data, 0o600); err != nil {
			return CommandResult{}, err
		}
		return CommandResult{Stdout: `{"downloaded":true}`}, nil
	case "sheets.update_formulas", "slides.update_presentation", "docs.update_doc", "gmail.create_draft":
		return CommandResult{Stdout: `{"status":"updated"}`}, nil
	default:
		return CommandResult{Stdout: `{"ok":true}`}, nil
	}
}

func flagValue(args []string, name string) string {
	prefix := "--" + name + "="
	for _, a := range args {
		if strings.HasPrefix(a, prefix) {
			return strings.TrimPrefix(a, prefix)
		}
	}
	return ""
}

func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSC4StudyPackFromEmailAndEventReopenExports(t *testing.T) {
	dir := privateTempDir(t)
	runner := newSyntheticRunner()
	svc, err := NewService(Config{
		DataDir: dir,
		Runner:  runner,
	})
	if err != nil {
		t.Fatal(err)
	}

	conn, err := svc.RegisterConnection(RegisterConnectionRequest{
		ID:              "study-acct",
		Workspace:       "uni",
		AccountID:       "acct-student-1",
		AccountEmail:    "student@school.example",
		AllowedServices: []string{"gmail", "calendar", "drive", "docs", "sheets", "slides"},
		AllowWrites:     true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Read test email and calendar event via scoped official gwscli commands.
	emailRes, err := svc.ExecuteRead(context.Background(), ReadRequest{
		ConnectionID: conn.ID,
		AccountID:    conn.AccountID,
		Generation:   conn.Generation,
		Operation:    "gmail.get_message",
		Params:       map[string]string{"messageId": "msg-42"},
	})
	if err != nil {
		t.Fatalf("read email: %v", err)
	}
	var email documents.StudyEmail
	if err := json.Unmarshal([]byte(emailRes.Stdout), &email); err != nil {
		t.Fatal(err)
	}

	eventRes, err := svc.ExecuteRead(context.Background(), ReadRequest{
		ConnectionID: conn.ID,
		AccountID:    conn.AccountID,
		Generation:   conn.Generation,
		Operation:    "calendar.get_event",
		Params:       map[string]string{"calendarId": "primary", "eventId": "evt-99"},
	})
	if err != nil {
		t.Fatalf("read event: %v", err)
	}
	var event documents.StudyEvent
	if err := json.Unmarshal([]byte(eventRes.Stdout), &event); err != nil {
		t.Fatal(err)
	}

	// Edit sheet formulas via approved gwscli sheets.update_formulas.
	sheetWrite := WriteRequest{
		IntentID:     "sheet-formula-1",
		Revision:     1,
		ConnectionID: conn.ID,
		AccountID:    conn.AccountID,
		Generation:   conn.Generation,
		Operation:    "sheets.update_formulas",
		Target:       "sheet-123",
		Params: map[string]string{
			"spreadsheetId": "sheet-123",
			"range":         "StudyPlan!B4",
			"formulasJson":  `[["=SUM(B2:B3)"]]`,
		},
	}
	prop, err := svc.ProposeWrite(sheetWrite)
	if err != nil || prop.Decision != policy.ApprovalRequired {
		t.Fatalf("propose sheet write = %+v, err=%v", prop, err)
	}
	if err := svc.ApproveOwner(prop.Digest, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ExecuteWrite(context.Background(), sheetWrite); err != nil {
		t.Fatalf("execute sheet formula write: %v", err)
	}

	// Export study pack via Drive exporter rooted inside confined exportDir and reopen every format.
	docSvc, err := documents.NewService(documents.Config{
		OutputDir:     svc.ExportDir(),
		DriveExporter: svc.DriveExporterFor(conn.ID, conn.AccountID, conn.Generation),
	})
	if err != nil {
		t.Fatal(err)
	}
	pack, err := docSvc.BuildAndVerifyStudyPack(context.Background(), documents.StudyPackRequest{
		Workspace: "uni",
		Title:     "Algorithms Study Pack",
		Email:     email,
		Event:     event,
		DriveRefs: documents.StudyDriveRefs{
			DocFileID:    "drv-doc-42",
			SheetFileID:  "drv-sheet-42",
			SlidesFileID: "drv-slides-42",
			PDFFileID:    "drv-doc-42",
		},
	})
	if err != nil {
		t.Fatalf("study pack build/verify failed: %v", err)
	}
	if !pack.Verification.Verified {
		t.Fatal("expected study pack verified")
	}
	if len(pack.Verification.XLSX.Formulas) == 0 || pack.Verification.XLSX.Formulas[0].Formula != "SUM(B2:B3)" {
		t.Fatalf("expected reopened SUM(B2:B3) formula, got %+v", pack.Verification.XLSX.Formulas)
	}
	if pack.Verification.PPTX.SlideCount != 2 {
		t.Fatalf("reopened slide count = %d, want 2", pack.Verification.PPTX.SlideCount)
	}
	if !pack.Verification.PDF.Valid || !strings.Contains(pack.Verification.PDF.FullText, "Algorithms Quiz 3") {
		t.Fatalf("reopened pdf invalid: %+v", pack.Verification.PDF)
	}
}

func TestSC4RevokedAccountAndSeparateGrants(t *testing.T) {
	runner := newSyntheticRunner()
	svc, err := NewService(Config{DataDir: privateTempDir(t), Runner: runner})
	if err != nil {
		t.Fatal(err)
	}
	connA, err := svc.RegisterConnection(RegisterConnectionRequest{
		ID: "acct-a", Workspace: "personal", AccountID: "google-a", AccountEmail: "a@example.test",
		AllowedServices: []string{"gmail", "calendar"}, AllowWrites: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	connB, err := svc.RegisterConnection(RegisterConnectionRequest{
		ID: "acct-b", Workspace: "work", AccountID: "google-b", AccountEmail: "b@example.test",
		AllowedServices: []string{"gmail", "calendar"}, AllowWrites: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GrantOwner(GrantRequest{
		ID: "grant-a-cal", ConnectionID: connA.ID, AccountID: connA.AccountID, Generation: connA.Generation,
		Operation: "calendar.create_event", Target: "primary", Classification: ClassPrivateCalendar,
	}); err != nil {
		t.Fatal(err)
	}

	// Account A's grant MUST NOT authorize Account B.
	propB, err := svc.ProposeWrite(WriteRequest{
		IntentID: "b-1", Revision: 1, ConnectionID: connB.ID, AccountID: connB.AccountID, Generation: connB.Generation,
		Operation: "calendar.create_event", Target: "primary",
		Params: map[string]string{"calendarId": "primary", "summary": "Solo block"},
	})
	if err != nil || propB.Decision != policy.ApprovalRequired {
		t.Fatalf("Account A grant leaked to Account B: %+v err=%v", propB, err)
	}

	// Revoke Account A -> reads and writes on A fail immediately, while B still reads fine.
	if _, err := svc.RevokeConnection(connA.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ExecuteRead(context.Background(), ReadRequest{
		ConnectionID: connA.ID, Operation: "gmail.get_message", Params: map[string]string{"messageId": "m1"},
	}); !errors.Is(err, ErrConnectionRevoked) {
		t.Fatalf("revoked read err = %v, want ErrConnectionRevoked", err)
	}
	if _, err := svc.ExecuteWrite(context.Background(), WriteRequest{
		IntentID: "a-after-revoke", Revision: 1, ConnectionID: connA.ID, AccountID: connA.AccountID, Generation: connA.Generation,
		Operation: "calendar.create_event", Target: "primary",
		Params: map[string]string{"calendarId": "primary", "summary": "Should fail"},
	}); !errors.Is(err, ErrConnectionRevoked) {
		t.Fatalf("revoked write err = %v, want ErrConnectionRevoked", err)
	}
	if _, err := svc.ExecuteRead(context.Background(), ReadRequest{
		ConnectionID: connB.ID, Operation: "gmail.get_message", Params: map[string]string{"messageId": "m2"},
	}); err != nil {
		t.Fatalf("unrelated account B failed after A revoked: %v", err)
	}
}

func TestSC4ExternalInvitationRequiresSeparateApprovalAndBlocksOutboundSends(t *testing.T) {
	runner := newSyntheticRunner()
	svc, err := NewService(Config{DataDir: privateTempDir(t), Runner: runner})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := svc.RegisterConnection(RegisterConnectionRequest{
		ID: "main-cal", Workspace: "uni", AccountID: "acct-1", AccountEmail: "owner@example.test",
		AllowedServices: []string{"calendar", "gmail", "drive"}, AllowWrites: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Standing grant for organizing private calendar is allowed...
	if _, err := svc.GrantOwner(GrantRequest{
		ID: "private-cal-grant", ConnectionID: conn.ID, AccountID: conn.AccountID, Generation: conn.Generation,
		Operation: "calendar.create_event", Target: "primary", Classification: ClassPrivateCalendar,
	}); err != nil {
		t.Fatal(err)
	}
	// ...but standing grants for external invitations or outbound sends are rejected.
	if _, err := svc.GrantOwner(GrantRequest{
		ID: "bad-ext-grant", ConnectionID: conn.ID, AccountID: conn.AccountID, Generation: conn.Generation,
		Operation: "calendar.create_event", Target: "primary", Classification: ClassExternalInvitation,
	}); !errors.Is(err, ErrExternalApprovalRequired) {
		t.Fatalf("expected ErrExternalApprovalRequired for standing external invite grant, got %v", err)
	}

	// Private calendar event succeeds under standing private grant.
	privReq := WriteRequest{
		IntentID: "priv-evt-1", Revision: 1, ConnectionID: conn.ID, AccountID: conn.AccountID, Generation: conn.Generation,
		Operation: "calendar.create_event", Target: "primary",
		Params: map[string]string{
			"calendarId": "primary",
			"summary":    "Solo study block",
			"attendees":  "owner@example.test",
		},
	}
	if prop, err := svc.ProposeWrite(privReq); err != nil || prop.Decision != policy.Authorized || prop.ExternalInvite {
		t.Fatalf("private calendar proposal = %+v err=%v", prop, err)
	}
	if _, err := svc.ExecuteWrite(context.Background(), privReq); err != nil {
		t.Fatalf("private calendar write failed: %v", err)
	}

	// External invitation on the SAME primary calendar MUST NOT use the private calendar grant.
	extReq := WriteRequest{
		IntentID: "ext-evt-1", Revision: 1, ConnectionID: conn.ID, AccountID: conn.AccountID, Generation: conn.Generation,
		Operation: "calendar.create_event", Target: "primary",
		Params: map[string]string{
			"calendarId": "primary",
			"summary":    "Group study session",
			"attendees":  "owner@example.test,colleague@external.test",
		},
	}
	extProp, err := svc.ProposeWrite(extReq)
	if err != nil || extProp.Decision != policy.ApprovalRequired || !extProp.ExternalInvite || extProp.Classification != ClassExternalInvitation {
		t.Fatalf("external invite proposal = %+v err=%v", extProp, err)
	}
	if _, err := svc.ExecuteWrite(context.Background(), extReq); !errors.Is(err, policy.ErrApprovalRequired) {
		t.Fatalf("unapproved external invite err = %v, want ErrApprovalRequired", err)
	}

	// Approve exact external invitation, then verify tampering attendee voids approval.
	if err := svc.ApproveOwner(extProp.Digest, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	tampered := extReq
	tampered.Params = map[string]string{
		"calendarId": "primary",
		"summary":    "Group study session",
		"attendees":  "owner@example.test,attacker@evil.test",
	}
	if _, err := svc.ExecuteWrite(context.Background(), tampered); !errors.Is(err, policy.ErrApprovalRequired) {
		t.Fatalf("tampered attendee err = %v, want ErrApprovalRequired", err)
	}

	// Exact approved external invitation succeeds once, and cannot be reused.
	if _, err := svc.ExecuteWrite(context.Background(), extReq); err != nil {
		t.Fatalf("exact approved external invite failed: %v", err)
	}
	reuse := extReq
	reuse.IntentID = "ext-evt-2"
	if _, err := svc.ExecuteWrite(context.Background(), reuse); !errors.Is(err, policy.ErrApprovalRequired) {
		t.Fatalf("reused approval err = %v, want ErrApprovalRequired", err)
	}

	// Outbound email sends and public Drive sharing are blocked by default.
	for _, op := range []string{"gmail.send_message", "gmail.reply", "gmail.forward", "drive.share_file"} {
		sendReq := WriteRequest{
			IntentID: "blocked-" + op, Revision: 1, ConnectionID: conn.ID, AccountID: conn.AccountID, Generation: conn.Generation,
			Operation: op, Target: "external@example.test",
		}
		if _, err := svc.ProposeWrite(sendReq); !errors.Is(err, ErrSendBlocked) {
			t.Fatalf("ProposeWrite(%s) err = %v, want ErrSendBlocked", op, err)
		}
		if _, err := svc.ExecuteWrite(context.Background(), sendReq); !errors.Is(err, ErrSendBlocked) {
			t.Fatalf("ExecuteWrite(%s) err = %v, want ErrSendBlocked", op, err)
		}
	}
}

// SC-3/4 failure acceptance & Security Review #1:
// Replace account A with account B under the same connection label exposing an identically named
// "primary" calendar. Session halts, surfaces stopped target, requires explicit reselection + fresh
// grant, and leaves BOTH calendars unchanged.
func TestSC34AccountReplacementHaltsSessionLeavesBothCalendarsUnchanged(t *testing.T) {
	runner := newSyntheticRunner()
	svc, err := NewService(Config{DataDir: privateTempDir(t), Runner: runner})
	if err != nil {
		t.Fatal(err)
	}
	connA, err := svc.RegisterConnection(RegisterConnectionRequest{
		ID: "shared-label", Workspace: "personal", AccountID: "account-A", AccountEmail: "a@example.test",
		AllowedServices: []string{"calendar"}, AllowWrites: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GrantOwner(GrantRequest{
		ID: "grant-a-primary", ConnectionID: connA.ID, AccountID: connA.AccountID, Generation: connA.Generation,
		Operation: "calendar.create_event", Target: "primary", Classification: ClassPrivateCalendar,
	}); err != nil {
		t.Fatal(err)
	}

	queuedForA := WriteRequest{
		IntentID: "evt-for-a", Revision: 1, ConnectionID: "shared-label",
		AccountID: "account-A", Generation: 1,
		Operation: "calendar.create_event", Target: "primary",
		Params: map[string]string{"calendarId": "primary", "summary": "Account A event"},
	}

	// Replace account A with account B under the SAME connection label while targeting "primary".
	replaced, err := svc.ReplaceAccount("shared-label", "account-B", "b@example.test", "primary")
	if err != nil {
		t.Fatal(err)
	}
	if replaced.Status != StatusHaltedAccountReplaced || replaced.StoppedTarget != "primary" || replaced.Generation != 2 || replaced.PreviousAccountID != "account-A" {
		t.Fatalf("unexpected replaced state: %+v", replaced)
	}

	// Resuming Account A's queued write MUST fail with ErrAccountReplaced (wrapping policy.ErrStale).
	if _, err := svc.ExecuteWrite(context.Background(), queuedForA); !errors.Is(err, ErrAccountReplaced) || !errors.Is(err, policy.ErrStale) {
		t.Fatalf("queued write after replacement err = %v, want ErrAccountReplaced/ErrStale", err)
	}

	// Even attempting a write with new account B / gen 2 BEFORE explicit reselection MUST fail.
	prematureB := WriteRequest{
		IntentID: "evt-for-b-early", Revision: 1, ConnectionID: "shared-label",
		AccountID: "account-B", Generation: 2,
		Operation: "calendar.create_event", Target: "primary",
		Params: map[string]string{"calendarId": "primary", "summary": "Premature B event"},
	}
	if _, err := svc.ExecuteWrite(context.Background(), prematureB); !errors.Is(err, ErrAccountReplaced) {
		t.Fatalf("premature B write err = %v, want ErrAccountReplaced", err)
	}

	// Neither calendar A nor calendar B was touched!
	if len(runner.calendarState["account-A"]) != 0 || len(runner.calendarState["account-B"]) != 0 {
		t.Fatalf("calendars modified during replacement: %+v", runner.calendarState)
	}

	// Explicit owner reselection unhalts, but old Account A grant still does NOT authorize B.
	if _, err := svc.ReselectAccount("shared-label", "account-B", 2); err != nil {
		t.Fatal(err)
	}
	propB, err := svc.ProposeWrite(prematureB)
	if err != nil || propB.Decision != policy.ApprovalRequired {
		t.Fatalf("expected fresh grant/approval after reselection, got %+v err=%v", propB, err)
	}
}

func TestWriteFailureLeavesPendingReceiptUntilReconciled(t *testing.T) {
	dir := privateTempDir(t)
	runner := newSyntheticRunner()
	runner.failNext = errors.New("network dropped after remote acceptance")

	svc, err := NewService(Config{DataDir: dir, Runner: runner})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := svc.RegisterConnection(RegisterConnectionRequest{
		ID: "work", Workspace: "work", AccountID: "acct-w", AccountEmail: "w@example.test",
		AllowedServices: []string{"gmail"}, AllowWrites: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := WriteRequest{
		IntentID: "draft-crash-1", Revision: 1, ConnectionID: conn.ID, AccountID: conn.AccountID, Generation: conn.Generation,
		Operation: "gmail.create_draft", Target: "drafts",
		Params: map[string]string{"to": "peer@example.test", "subject": "Update", "body": "Draft body"},
	}
	prop, err := svc.ProposeWrite(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.ApproveOwner(prop.Digest, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	res, err := svc.ExecuteWrite(context.Background(), req)
	if !errors.Is(err, policy.ErrUnknownOutcome) || res.Receipt.Status != "pending" {
		t.Fatalf("crash write = %+v err=%v", res, err)
	}
	// Re-running MUST NOT re-dispatch.
	res2, err := svc.ExecuteWrite(context.Background(), req)
	if !errors.Is(err, policy.ErrUnknownOutcome) || res2.Receipt.Status != "pending" {
		t.Fatalf("retry write = %+v err=%v", res2, err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("runner calls = %d, want 1 (no duplicate dispatch)", len(runner.calls))
	}
	// Reconcile requires provider evidence.
	if _, err := svc.ReconcileOwner(req.IntentID, "draft-id-9", nil); !errors.Is(err, policy.ErrUnknownOutcome) {
		t.Fatalf("empty evidence reconcile = %v", err)
	}
	rec, err := svc.ReconcileOwner(req.IntentID, "draft-id-9", []byte("provider draft receipt"))
	if err != nil || rec.Status != "completed" || rec.Outcome != "draft-id-9" {
		t.Fatalf("reconcile = %+v err=%v", rec, err)
	}
}

func TestExecRunnerIsolationAllowlistAndRedaction(t *testing.T) {
	dir := privateTempDir(t)
	fakeBin := filepath.Join(dir, "gwscli")
	script := `#!/bin/sh
printf 'HOME=%s\nGCLI=%s\nTOKEN=%s\nARGS=%s\n' "$HOME" "$GCLI_ACCESS_TOKEN" "$GWSCLI_OAUTH_TOKEN" "$*"
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GCLI_ACCESS_TOKEN", "personal-host-secret-must-not-leak")

	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	tokenExp := now.Add(30 * time.Minute)
	svc, err := NewService(Config{
		DataDir:    dir,
		BinaryPath: fakeBin,
		Now:        func() time.Time { return now },
		TokenProvider: func(_ context.Context, _, _ string) (TokenMaterial, error) {
			return TokenMaterial{AccessToken: "ya29.synthetic-secret-token-12345", ExpiresAt: tokenExp}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := svc.RegisterConnection(RegisterConnectionRequest{
		ID: "iso", Workspace: "test", AccountID: "acct-iso", AccountEmail: "iso@example.test",
		AllowedServices: []string{"gmail", "drive"},
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := svc.ExecuteRead(context.Background(), ReadRequest{
		ConnectionID: conn.ID,
		Operation:    "gmail.search_threads",
		Params:       map[string]string{"query": "midterm"},
	})
	if err != nil {
		t.Fatalf("isolated gwscli read failed: %v", err)
	}
	wantHome := filepath.Join(dir, "google-profiles", "iso", "acct-iso")
	if !strings.Contains(res.Stdout, "HOME="+wantHome) {
		t.Fatalf("expected isolated HOME=%s, got:\n%s", wantHome, res.Stdout)
	}
	if strings.Contains(res.Stdout, "personal-host-secret-must-not-leak") {
		t.Fatalf("host GCLI_ACCESS_TOKEN leaked into subprocess:\n%s", res.Stdout)
	}
	if strings.Contains(res.Stdout, "ya29.synthetic-secret-token-12345") {
		t.Fatalf("oauth token was not redacted from output:\n%s", res.Stdout)
	}
	if !strings.Contains(res.Stdout, "ARGS=gmail search_threads --query=midterm") {
		t.Fatalf("unexpected argv:\n%s", res.Stdout)
	}

	// Expired token must be rejected BEFORE running gwscli.
	tokenExp = now.Add(-time.Minute)
	if _, err := svc.ExecuteRead(context.Background(), ReadRequest{
		ConnectionID: conn.ID,
		Operation:    "gmail.search_threads",
		Params:       map[string]string{"query": "midterm"},
	}); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expired token err = %v, want ErrTokenExpired", err)
	}
	tokenExp = now.Add(30 * time.Minute)

	// Disallowed arbitrary operation and path traversal must fail.
	if _, err := svc.ExecuteRead(context.Background(), ReadRequest{
		ConnectionID: conn.ID,
		Operation:    "auth.login",
	}); !errors.Is(err, ErrDisallowedOperation) {
		t.Fatalf("arbitrary op err = %v, want ErrDisallowedOperation", err)
	}
	if _, err := svc.ExecuteRead(context.Background(), ReadRequest{
		ConnectionID: conn.ID,
		Operation:    "drive.download_file_content",
		Params: map[string]string{
			"fileId":          "f1",
			"exportMimeType":  documents.MimePDF,
			"destinationPath": "../../etc/passwd",
		},
	}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("path traversal err = %v, want ErrPathEscape", err)
	}
}

func TestConfinePathRejectsSymlinkEscapesAndDanglingLinks(t *testing.T) {
	base := t.TempDir()
	rootDir := filepath.Join(base, "exports")
	outsideDir := filepath.Join(base, "outside")
	if err := os.MkdirAll(filepath.Join(rootDir, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Symlinked directory pointing outside confined root.
	symDir := filepath.Join(rootDir, "escape-dir")
	if err := os.Symlink(outsideDir, symDir); err != nil {
		t.Fatal(err)
	}
	// 2. Symlinked file pointing to an existing file outside confined root.
	symFile := filepath.Join(rootDir, "escape-file.pdf")
	if err := os.Symlink(outsideFile, symFile); err != nil {
		t.Fatal(err)
	}
	// 3. Dangling symlink file pointing to a non-existent file outside confined root.
	danglingFile := filepath.Join(rootDir, "dangling-file.pdf")
	if err := os.Symlink(filepath.Join(outsideDir, "created-via-symlink.pdf"), danglingFile); err != nil {
		t.Fatal(err)
	}
	// 4. Dangling symlink directory pointing to a non-existent dir outside confined root.
	danglingDir := filepath.Join(rootDir, "dangling-dir")
	if err := os.Symlink(filepath.Join(outsideDir, "missing-dir"), danglingDir); err != nil {
		t.Fatal(err)
	}
	// 5. Symlink component inside confined root pointing to another subdirectory inside root.
	internalLink := filepath.Join(rootDir, "alias-dir")
	if err := os.Symlink(filepath.Join(rootDir, "real"), internalLink); err != nil {
		t.Fatal(err)
	}

	badTargets := []string{
		"escape-dir/secret.txt",
		"escape-dir/new.pdf",
		filepath.Join(rootDir, "escape-dir", "new.pdf"),
		"escape-file.pdf",
		filepath.Join(rootDir, "escape-file.pdf"),
		"dangling-file.pdf",
		"dangling-dir/out.pdf",
		"alias-dir/out.pdf",
		".",
		"..",
		outsideFile,
	}
	for _, target := range badTargets {
		if got, err := confinePath(rootDir, target); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("confinePath(%q) = (%q, %v), want ErrPathEscape", target, got, err)
		}
	}

	// Legitimate non-existent nested path inside confined root must succeed.
	okPath, err := confinePath(rootDir, "real/nested/report.pdf")
	if err != nil {
		t.Fatalf("confinePath legitimate nested path failed: %v", err)
	}
	canonRoot, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(okPath, canonRoot+string(filepath.Separator)) {
		t.Fatalf("confined path %q not under canonical root %q", okPath, canonRoot)
	}

	// End-to-end check through Service.ExecuteRead -> BuildArgs -> confinePath.
	svcDir := privateTempDir(t)
	svc, err := NewService(Config{DataDir: svcDir, Runner: newSyntheticRunner()})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := svc.RegisterConnection(RegisterConnectionRequest{
		ID: "sym-conn", Workspace: "sec", AccountID: "acct-sym", AccountEmail: "sym@example.test",
		AllowedServices: []string{"drive"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(svc.ExportDir(), "sym-out")); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ExecuteRead(context.Background(), ReadRequest{
		ConnectionID: conn.ID,
		Operation:    "drive.download_file_content",
		Params: map[string]string{
			"fileId":          "f1",
			"exportMimeType":  documents.MimePDF,
			"destinationPath": "sym-out/stolen.pdf",
		},
	}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("service symlink escape err = %v, want ErrPathEscape", err)
	}
}

func TestExecRunnerAndBoundedCmdNoPipeDeadlockOnLargeOutput(t *testing.T) {
	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "gwscli")
	// Write 256 KiB (>64 KiB OS pipe buffer) to stderr BEFORE writing >4 MiB to stdout.
	// Without concurrent reading and full draining to io.Discard, this deadlocks deterministically.
	script := `#!/bin/sh
printf 'ya29.secret-stderr-token-99999 ' >&2
dd if=/dev/zero bs=1024 count=256 2>/dev/null | tr '\0' 'E' >&2
printf 'STDOUT_PREFIX:'
dd if=/dev/zero bs=65536 count=70 2>/dev/null | tr '\0' 'O'
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	spec, ok := LookupOperation("gmail.search_threads")
	if !ok {
		t.Fatal("missing gmail.search_threads spec")
	}
	runner := &ExecRunner{
		BinaryPath: fakeBin,
		Timeout:    5 * time.Second,
	}
	res, err := runner.Run(context.Background(), Invocation{
		Spec:       spec,
		ProfileDir: filepath.Join(dir, "profile"),
		Args:       []string{"gmail", "search_threads"},
		Token:      TokenMaterial{AccessToken: "ya29.secret-stderr-token-99999", ExpiresAt: time.Now().Add(time.Hour)},
	})
	if err != nil {
		t.Fatalf("ExecRunner.Run deadlocked or failed on large stderr+stdout: %v", err)
	}
	if !strings.HasPrefix(res.Stdout, "STDOUT_PREFIX:") {
		t.Fatalf("missing stdout prefix, len=%d", len(res.Stdout))
	}
	if len(res.Stdout) > maxCommandOutputBytes {
		t.Fatalf("stdout exceeded cap: %d > %d", len(res.Stdout), maxCommandOutputBytes)
	}
	if len(res.Stderr) > maxCommandStderrBytes {
		t.Fatalf("stderr exceeded cap: %d > %d", len(res.Stderr), maxCommandStderrBytes)
	}
	if strings.Contains(res.Stderr, "ya29.secret-stderr-token-99999") {
		t.Fatal("secret leaked in stderr")
	}

	// Verify runBoundedCmd also drains both pipes concurrently without deadlocking.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", `dd if=/dev/zero bs=1024 count=256 2>/dev/null | tr '\0' 'E' >&2; dd if=/dev/zero bs=1024 count=256 2>/dev/null | tr '\0' 'A'`)
	out, err := runBoundedCmd(cmd, 1024)
	if err != nil {
		t.Fatalf("runBoundedCmd deadlocked or failed: %v", err)
	}
	if len(out) != 1024 {
		t.Fatalf("runBoundedCmd len = %d, want 1024", len(out))
	}
}
