package policy

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod temp dir: %v", err)
	}
	return dir
}

func setup(t *testing.T) (*Store, Action, string) {
	t.Helper()
	s, e := Open(filepath.Join(privateTempDir(t), "policy.json"))
	if e != nil {
		t.Fatal(e)
	}
	a := Action{Revision: 1, Operation: "send", Connection: "mail", Account: "acct-1", Generation: 2, Target: "recipient@example.test", Payload: "hello", Owner: "owner", Classification: "public"}
	if e = s.SetConnectionGeneration(a.Connection, a.Generation); e != nil {
		t.Fatal(e)
	}
	return s, a, digest(a)
}

func TestApprovalBindsExactIntentAndIsSingleUse(t *testing.T) {
	s, a, d := setup(t)
	if decision, _, e := s.Proposal(a); decision != ApprovalRequired || e != nil {
		t.Fatalf("proposal = %q, %v", decision, e)
	}
	if e := s.ApproveOwner(d, time.Now().Add(time.Hour)); e != nil {
		t.Fatal(e)
	}
	changed := a
	changed.Payload = "different"
	calls := 0
	if _, e := s.Execute("i1", changed, func(string) (string, error) { calls++; return "sent", nil }); !errors.Is(e, ErrApprovalRequired) {
		t.Fatalf("changed action: %v", e)
	}
	if _, e := s.Execute("i1", a, func(string) (string, error) { calls++; return "sent", nil }); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Execute("i2", a, func(string) (string, error) { calls++; return "sent", nil }); !errors.Is(e, ErrApprovalRequired) {
		t.Fatalf("approval reuse: %v", e)
	}
	if calls != 1 {
		t.Fatalf("dispatch calls = %d", calls)
	}
}

func TestCrashAfterDispatchStaysPendingUntilEvidence(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "policy.json")
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	a := Action{Operation: "submit", Connection: "svc", Account: "a", Generation: 1, Target: "record", Payload: "write"}
	_ = s.SetConnectionGeneration("svc", 1)
	d := digest(a)
	_ = s.ApproveOwner(d, time.Now().Add(time.Hour))
	called := 0
	r, e := s.Execute("intent", a, func(key string) (string, error) {
		called++
		if key != "intent" {
			t.Fatalf("key %q", key)
		}
		return "", errors.New("connection lost after remote acceptance")
	})
	if !errors.Is(e, ErrUnknownOutcome) || r.Status != "pending" {
		t.Fatalf("execute = %#v, %v", r, e)
	}
	s, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Execute("intent", a, func(string) (string, error) { called++; return "duplicate", nil }); !errors.Is(e, ErrUnknownOutcome) {
		t.Fatalf("resume = %v", e)
	}
	if called != 1 {
		t.Fatalf("replayed dispatch %d times", called)
	}
	if _, e = s.ReconcileOwner("intent", "accepted", nil); !errors.Is(e, ErrUnknownOutcome) {
		t.Fatalf("empty evidence: %v", e)
	}
	r, e = s.ReconcileOwner("intent", "accepted", []byte("provider receipt"))
	if e != nil || r.Status != "completed" || r.Outcome != "accepted" {
		t.Fatalf("reconcile = %#v, %v", r, e)
	}
}

func TestRevocationGenerationAndForgetBlockDispatch(t *testing.T) {
	s, a, d := setup(t)
	if e := s.GrantOwner("g", a); e != nil {
		t.Fatal(e)
	}
	if e := s.RevokeOwner("g"); e != nil {
		t.Fatal(e)
	}
	if decision, _, e := s.Proposal(a); decision != ApprovalRequired || e != nil {
		t.Fatalf("revoked proposal = %q, %v", decision, e)
	}
	if e := s.SetSourceVersion("doc", 4); e != nil {
		t.Fatal(e)
	}
	a.SourceVersions = map[string]uint64{"doc": 4}
	d = digest(a)
	_ = s.ApproveOwner(d, time.Now().Add(time.Hour))
	_ = s.ForgetOwner("doc")
	if _, e := s.Execute("stale", a, func(string) (string, error) { t.Fatal("stale dispatch"); return "", nil }); !errors.Is(e, ErrStale) {
		t.Fatalf("stale source: %v", e)
	}
	a.SourceVersions = nil
	_ = s.SetConnectionGeneration("mail", 3)
	if _, e := s.Execute("replaced", a, func(string) (string, error) { t.Fatal("replaced dispatch"); return "", nil }); !errors.Is(e, ErrStale) {
		t.Fatalf("stale generation: %v", e)
	}
}

func TestFailedWriteCannotGrantAuthority(t *testing.T) {
	s, a, d := setup(t)
	path := s.path
	s.path = filepath.Dir(path)
	if s.GrantOwner("invalid", a) == nil || s.ApproveOwner(d, time.Now().Add(time.Hour)) == nil {
		t.Fatal("write succeeded over directory")
	}
	s.path = path
	if decision, _, _ := s.Proposal(a); decision != ApprovalRequired {
		t.Fatal("failed grant became active")
	}
	if _, err := s.Execute("x", a, func(string) (string, error) { t.Fatal("failed approval dispatched"); return "", nil }); !errors.Is(err, ErrApprovalRequired) {
		t.Fatal(err)
	}
}

// The external append survives process death independently of the action store.
func TestProcessDeathAfterAcceptance(t *testing.T) {
	dir := privateTempDir(t)
	if worker := os.Getenv("POLICY_CRASH_FIXTURE"); worker != "" {
		s, err := Open(filepath.Join(worker, "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		a := Action{Operation: "send", Connection: "mail", Generation: 1, Account: "a", Target: "recipient", Payload: "note"}
		if err := s.SetConnectionGeneration("mail", 1); err != nil {
			t.Fatal(err)
		}
		if err := s.ApproveOwner(digest(a), time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		_, err = s.Execute("delivery", a, func(key string) (string, error) {
			if err := os.WriteFile(filepath.Join(worker, "accepted"), []byte(key), 0600); err != nil {
				t.Fatal(err)
			}
			os.Exit(23)
			return "", nil
		})
		t.Fatalf("no dispatch: %v", err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessDeathAfterAcceptance$")
	cmd.Env = append(os.Environ(), "POLICY_CRASH_FIXTURE="+dir)
	out, err := cmd.CombinedOutput()
	if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 23 {
		t.Fatalf("worker: %v %s", err, out)
	}
	proof, err := os.ReadFile(filepath.Join(dir, "accepted"))
	if err != nil || string(proof) != "delivery" {
		t.Fatal("missing acceptance")
	}
	for range 2 {
		s, err := Open(filepath.Join(dir, "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		a := Action{Operation: "send", Connection: "mail", Generation: 1, Account: "a", Target: "recipient", Payload: "note"}
		r, err := s.Execute("delivery", a, func(string) (string, error) { t.Fatal("replayed after crash"); return "", nil })
		if !errors.Is(err, ErrUnknownOutcome) || r.Status != "pending" {
			t.Fatalf("unexpected receipt %v %v", r, err)
		}
	}
}

func TestTypedGrantsTaskRevisionConnectionRevokeAndRedaction(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	s, err := Open(filepath.Join(privateTempDir(t), "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return now }
	s.SetRedactionSecrets("runtime-owner-token-secret-xyz")

	b, err := s.BindConnection("mail", "acct-1", "Inbox", "server", "https://mail.example.test")
	if err != nil || b.Generation != 1 {
		t.Fatalf("BindConnection = %+v, %v", b, err)
	}
	if err := s.GrantTypedOwner(Grant{
		ID:                "g-typed",
		Subject:           "owner",
		Workspace:         "personal",
		Connection:        "mail",
		Account:           "acct-1",
		Generation:        1,
		Operation:         "draft",
		Target:            "inbox",
		AllowedRecipients: []string{"friend@example.test"},
		MinRevision:       2,
		Expires:           now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("GrantTypedOwner: %v", err)
	}

	act := Action{
		TaskID:         "task-1",
		Workspace:      "personal",
		Revision:       2,
		Operation:      "draft",
		Connection:     "mail",
		Account:        "acct-1",
		Generation:     1,
		Device:         "server",
		Origin:         "https://mail.example.test",
		Target:         "inbox",
		Recipient:      "friend@example.test",
		Payload:        "Draft body",
		Classification: "private",
		Owner:          "owner",
	}
	if dec, _, err := s.Proposal(act); err != nil || dec != Authorized {
		t.Fatalf("Proposal = %q, %v", dec, err)
	}

	// Expiry voids typed grant.
	now = now.Add(11 * time.Minute)
	if dec, _, err := s.Proposal(act); err != nil || dec != ApprovalRequired {
		t.Fatalf("expired Proposal = %q, %v; want approvalRequired", dec, err)
	}
	now = now.Add(-10 * time.Minute)

	// Task revision floor invalidates stale revision.
	if err := s.SetTaskRevision("task-1", 3); err != nil {
		t.Fatalf("SetTaskRevision: %v", err)
	}
	if dec, _, err := s.Proposal(act); dec != Denied || !errors.Is(err, ErrStale) {
		t.Fatalf("stale task rev Proposal = %q, %v", dec, err)
	}
	act.Revision = 3
	if dec, _, err := s.Proposal(act); err != nil || dec != Authorized {
		t.Fatalf("updated rev Proposal = %q, %v", dec, err)
	}

	// Redact strips PEM keys, Bearer tokens, URL userinfo/query secrets, and runtime secrets.
	raw := "ok runtime-owner-token-secret-xyz Bearer tok_1234567890 https://u:p@h.test/x?token=sec1&ok=2 -----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
	redacted := Redact(raw, "runtime-owner-token-secret-xyz")
	for _, leak := range []string{"runtime-owner-token-secret-xyz", "tok_1234567890", "u:p", "sec1", "BEGIN PRIVATE KEY"} {
		if strings.Contains(redacted, leak) {
			t.Fatalf("Redact leaked %q in %q", leak, redacted)
		}
	}

	// RevokeConnection invalidates connection and active grants immediately.
	if _, err := s.RevokeConnection("mail"); err != nil {
		t.Fatalf("RevokeConnection: %v", err)
	}
	if _, err := s.Execute("after-revoke", act, func(string) (string, error) {
		t.Fatal("dispatched on revoked connection")
		return "", nil
	}); !errors.Is(err, ErrStale) {
		t.Fatalf("Execute after RevokeConnection = %v, want ErrStale", err)
	}
}

func TestConnectionOriginAndDeviceEmptyBypassRejected(t *testing.T) {
	s, err := Open(filepath.Join(privateTempDir(t), "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.BindConnection("mail", "acct-1", "Inbox", "laptop-a", "https://mail.example.test")
	if err != nil {
		t.Fatal(err)
	}

	base := Action{
		Operation:      "send",
		Connection:     "mail",
		Account:        "acct-1",
		Generation:     b.Generation,
		Device:         "laptop-a",
		Origin:         "https://mail.example.test",
		Target:         "thread-1",
		Payload:        "hi",
		Owner:          "owner",
		Classification: "public",
	}
	if dec, _, err := s.Proposal(base); err != nil || dec != ApprovalRequired {
		t.Fatalf("matching Device+Origin Proposal = (%q, %v), want approvalRequired", dec, err)
	}

	// Empty Origin or wrong Origin MUST fail closed with ErrStale.
	noOrigin := base
	noOrigin.Origin = ""
	if dec, _, err := s.Proposal(noOrigin); dec != Denied || !errors.Is(err, ErrStale) {
		t.Fatalf("empty Origin bypass Proposal = (%q, %v), want (denied, ErrStale)", dec, err)
	}
	wrongOrigin := base
	wrongOrigin.Origin = "https://evil.example.test"
	if dec, _, err := s.Proposal(wrongOrigin); dec != Denied || !errors.Is(err, ErrStale) {
		t.Fatalf("mismatched Origin Proposal = (%q, %v), want (denied, ErrStale)", dec, err)
	}

	// Empty Device or wrong Device MUST fail closed with ErrStale.
	noDevice := base
	noDevice.Device = ""
	if dec, _, err := s.Proposal(noDevice); dec != Denied || !errors.Is(err, ErrStale) {
		t.Fatalf("empty Device bypass Proposal = (%q, %v), want (denied, ErrStale)", dec, err)
	}
	wrongDevice := base
	wrongDevice.Device = "laptop-b"
	if dec, _, err := s.Proposal(wrongDevice); dec != Denied || !errors.Is(err, ErrStale) {
		t.Fatalf("mismatched Device Proposal = (%q, %v), want (denied, ErrStale)", dec, err)
	}
}

func TestTypedGrantEnforcesSubjectClassificationAndAttachments(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	s, err := Open(filepath.Join(privateTempDir(t), "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return now }
	if _, err := s.BindConnection("mail", "acct-1", "Mail", "server", "https://mail.example.test"); err != nil {
		t.Fatal(err)
	}

	if err := s.GrantTypedOwner(Grant{
		ID:                 "g-scoped",
		Subject:            "owner-alice",
		Workspace:          "work",
		Connection:         "mail",
		Account:            "acct-1",
		Generation:         1,
		Device:             "server",
		Origin:             "https://mail.example.test",
		Operation:          "routine_message",
		Target:             "inbox",
		Classification:     "internal",
		AllowedRecipients:  []string{"bob@example.test"},
		AllowedAttachments: []string{"sha256:allowed-report"},
		Expires:            now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	act := Action{
		Workspace:      "work",
		Operation:      "routine_message",
		Connection:     "mail",
		Account:        "acct-1",
		Generation:     1,
		Device:         "server",
		Origin:         "https://mail.example.test",
		Target:         "inbox",
		Recipient:      "bob@example.test",
		Classification: "internal",
		Subject:        "owner-alice",
		Owner:          "owner-alice",
		Payload:        "status update",
	}
	if dec, _, err := s.Proposal(act); err != nil || dec != Authorized {
		t.Fatalf("matching action = (%q, %v), want authorized", dec, err)
	}

	// Wrong Subject must NOT match typed grant.
	wrongSub := act
	wrongSub.Subject = "owner-mallory"
	wrongSub.Owner = "owner-mallory"
	if dec, _, err := s.Proposal(wrongSub); err != nil || dec != ApprovalRequired {
		t.Fatalf("wrong subject = (%q, %v), want approvalRequired", dec, err)
	}

	// Wrong Classification must NOT match typed grant.
	wrongClass := act
	wrongClass.Classification = "confidential"
	if dec, _, err := s.Proposal(wrongClass); err != nil || dec != ApprovalRequired {
		t.Fatalf("wrong classification = (%q, %v), want approvalRequired", dec, err)
	}

	// Allowlisted attachment succeeds.
	okAtt := act
	okAtt.Attachments = []string{"sha256:allowed-report"}
	if dec, _, err := s.Proposal(okAtt); err != nil || dec != Authorized {
		t.Fatalf("allowlisted attachment = (%q, %v), want authorized", dec, err)
	}

	// Unallowlisted attachment MUST NOT match typed grant.
	badAtt := act
	badAtt.Attachments = []string{"sha256:secret-keys"}
	if dec, _, err := s.Proposal(badAtt); err != nil || dec != ApprovalRequired {
		t.Fatalf("unallowlisted attachment = (%q, %v), want approvalRequired", dec, err)
	}

	// Grant without AllowedAttachments rejects ANY non-empty attachment.
	if err := s.GrantTypedOwner(Grant{
		ID:         "g-no-att",
		Subject:    "owner-alice",
		Workspace:  "work",
		Connection: "mail",
		Account:    "acct-1",
		Generation: 1,
		Operation:  "draft",
		Target:     "inbox",
		Expires:    now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	draftWithAtt := act
	draftWithAtt.Operation = "draft"
	draftWithAtt.Attachments = []string{"sha256:anything"}
	if dec, _, err := s.Proposal(draftWithAtt); err != nil || dec != ApprovalRequired {
		t.Fatalf("attachment on no-attachment grant = (%q, %v), want approvalRequired", dec, err)
	}
}

func TestExecuteIdempotencyKeyBlocksDuplicateDispatchAcrossNewIntentID(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "policy.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.BindConnection("mail", "acct-1", "Mail", "server", "https://mail.example.test"); err != nil {
		t.Fatal(err)
	}
	a := Action{
		Operation:      "send",
		Connection:     "mail",
		Account:        "acct-1",
		Generation:     1,
		Device:         "server",
		Origin:         "https://mail.example.test",
		Target:         "thread-9",
		Recipient:      "alice@example.test",
		Payload:        "once only",
		IdempotencyKey: "idemp-send-42",
		Owner:          "owner",
		Classification: "public",
		Effect:         true,
	}
	if err := s.ApproveOwner(digest(a), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	calls := 0
	r1, err := s.Execute("intent-1", a, func(key string) (string, error) {
		calls++
		if key != "idemp-send-42" {
			t.Fatalf("dispatch key = %q, want idemp-send-42", key)
		}
		return "", errors.New("network dropped after remote accept")
	})
	if !errors.Is(err, ErrUnknownOutcome) || r1.Status != "pending" {
		t.Fatalf("first execute = %+v, %v", r1, err)
	}

	// Reopen from disk and retry with a BRAND NEW intentID but the SAME IdempotencyKey!
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// Even with a fresh approval for the same action, IdempotencyKey MUST block duplicate dispatch.
	if err := s2.ApproveOwner(digest(a), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	r2, err := s2.Execute("intent-2-after-crash", a, func(string) (string, error) {
		calls++
		return "duplicate", nil
	})
	if !errors.Is(err, ErrUnknownOutcome) || r2.IntentID != "intent-1" || calls != 1 {
		t.Fatalf("retry with new intentID = %+v, err=%v calls=%d", r2, err, calls)
	}

	// Mismatched action payload reusing the same IdempotencyKey MUST fail closed (ErrDenied).
	tampered := a
	tampered.Payload = "different payload"
	if err := s2.ApproveOwner(digest(tampered), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Execute("intent-3-tampered", tampered, func(string) (string, error) {
		calls++
		return "bad", nil
	}); !errors.Is(err, ErrDenied) || calls != 1 {
		t.Fatalf("tampered idempotency reuse err = %v calls=%d, want ErrDenied", err, calls)
	}

	// After reconciliation, retrying with yet another intentID returns the completed receipt with 0 dispatch.
	if _, err := s2.ReconcileOwner("intent-1", "delivered", []byte("receipt-proof")); err != nil {
		t.Fatal(err)
	}
	r3, err := s2.Execute("intent-4-post-reconcile", a, func(string) (string, error) {
		calls++
		return "dup2", nil
	})
	if err != nil || r3.Status != "completed" || r3.Outcome != "delivered" || calls != 1 {
		t.Fatalf("post-reconcile retry with new intentID = %+v, err=%v calls=%d", r3, err, calls)
	}
}

func TestGrantOwnerRedactsRawActionOnDiskAndListGrants(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "policy.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.SetRedactionSecrets("secret-bearer-token-999999")
	if _, err := s.BindConnection("mail", "acct-1", "Mail", "server", "https://mail.example.test"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSourceVersion("entry:m1", 1); err != nil {
		t.Fatal(err)
	}

	act := Action{
		TaskID:         "task-1",
		Workspace:      "work",
		Revision:       1,
		Operation:      "send",
		Connection:     "mail",
		Account:        "acct-1",
		Generation:     1,
		Device:         "server",
		Origin:         "https://mail.example.test",
		Target:         "https://alice:topsecretpass@mail.example.test/draft?token=secret-bearer-token-999999",
		Recipient:      "private-recipient-ceo@example.test",
		Attachments:    []string{"/private/payroll-2026.pdf"},
		Payload:        "CONFIDENTIAL_MERGER_PAYLOAD_DO_NOT_PERSIST",
		Classification: "private",
		Owner:          "owner",
		SourceVersions: map[string]uint64{"entry:m1": 1},
	}
	if err := s.GrantOwner("g-exact", act); err != nil {
		t.Fatal(err)
	}

	// Exact action is authorized both before and after reload from disk.
	if dec, _, err := s.Proposal(act); err != nil || dec != Authorized {
		t.Fatalf("Proposal after GrantOwner = (%q, %v), want authorized", dec, err)
	}
	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		"CONFIDENTIAL_MERGER_PAYLOAD_DO_NOT_PERSIST",
		"private-recipient-ceo@example.test",
		"payroll-2026.pdf",
		"topsecretpass",
		"secret-bearer-token-999999",
	} {
		if strings.Contains(string(disk), secret) {
			t.Fatalf("actions.json leaked unredacted grant field %q", secret)
		}
	}
	for _, g := range s.ListGrants() {
		if g.Action.Payload != "" || g.Action.Recipient != "" || len(g.Action.Attachments) > 0 || g.Action.Target != "" {
			t.Fatalf("ListGrants exposed raw Action fields: %+v", g.Action)
		}
	}

	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if dec, _, err := s2.Proposal(act); err != nil || dec != Authorized {
		t.Fatalf("Proposal after reload = (%q, %v), want authorized", dec, err)
	}
	// ForgetOwner still revokes the digest-bound grant via persisted SourceVersions!
	if err := s2.ForgetOwner("entry:m1"); err != nil {
		t.Fatal(err)
	}
	if dec, _, err := s2.Proposal(act); dec != Denied || !errors.Is(err, ErrStale) {
		t.Fatalf("Proposal after ForgetOwner = (%q, %v), want (denied, ErrStale)", dec, err)
	}
}

func TestOpenAndPersistRejectLoosePermissionsAndSymlinks(t *testing.T) {
	// 1. 0755 directory rejected on Open.
	looseDir := filepath.Join(t.TempDir(), "loose")
	if err := os.MkdirAll(looseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(looseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(looseDir, "actions.json")); err == nil {
		t.Fatalf("expected Open to reject 0755 directory")
	}

	// 2. 0750 directory rejected on Open.
	if err := os.Chmod(looseDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(looseDir, "actions.json")); err == nil {
		t.Fatalf("expected Open to reject 0750 directory")
	}

	// 3. 0644 existing actions.json rejected on Open and persist.
	privDir := privateTempDir(t)
	storePath := filepath.Join(privDir, "actions.json")
	s, err := Open(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetConnectionGeneration("mail", 1); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(storePath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(storePath); err == nil {
		t.Fatalf("expected Open to reject 0644 actions.json")
	}
	if err := s.SetConnectionGeneration("mail", 2); err == nil {
		t.Fatalf("expected persist to reject 0644 actions.json")
	}

	// 4. Symlink target rejected on Open.
	realFile := filepath.Join(privDir, "real.json")
	if err := os.WriteFile(realFile, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(privDir, "link.json")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(linkPath); err == nil {
		t.Fatalf("expected Open to reject symlink actions.json")
	}
}

func TestOpenStripsLegacyLogicalSourceKeysAndRevokesStaleGrants(t *testing.T) {
	privDir := privateTempDir(t)
	storePath := filepath.Join(privDir, "actions.json")

	const (
		legacySecretKey = "src:work:LEGACY_POLICY_SECRET_909"
		hashedKeepKey   = "src:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	)

	legacyAct := Action{
		TaskID:         "task-legacy",
		Workspace:      "work",
		Operation:      "send_message",
		Connection:     "mail",
		Account:        "acct-1",
		Generation:     1,
		Target:         "alice@example.com",
		Payload:        "send update",
		SourceVersions: map[string]uint64{legacySecretKey: 1},
		Effect:         true,
		Revision:       1,
	}
	hashedAct := Action{
		TaskID:         "task-hashed",
		Workspace:      "work",
		Operation:      "send_message",
		Connection:     "mail",
		Account:        "acct-1",
		Generation:     1,
		Target:         "bob@example.com",
		Payload:        "send hashed update",
		SourceVersions: map[string]uint64{hashedKeepKey: 2},
		Effect:         true,
		Revision:       1,
	}

	// Seed a pre-upgrade actions.json containing a legacy plaintext logical source key in Sources and Grants,
	// plus an active unexpired approval digest for legacyAct and a valid hashed-key grant.
	rawState := state{
		Grants: map[string]Grant{
			"g-legacy": {
				ID:             "g-legacy",
				Workspace:      "work",
				Connection:     "mail",
				Account:        "acct-1",
				Generation:     1,
				Operation:      "send_message",
				ActionDigest:   digest(legacyAct),
				SourceVersions: map[string]uint64{legacySecretKey: 1},
				Expires:        time.Now().Add(time.Hour),
			},
			"g-hashed": {
				ID:             "g-hashed",
				Workspace:      "work",
				Connection:     "mail",
				Account:        "acct-1",
				Generation:     1,
				Operation:      "send_message",
				ActionDigest:   digest(hashedAct),
				SourceVersions: map[string]uint64{hashedKeepKey: 2},
				Expires:        time.Now().Add(time.Hour),
			},
		},
		Approvals: map[string]approval{
			digest(legacyAct): {
				Digest:  digest(legacyAct),
				Expires: time.Now().Add(time.Hour),
			},
		},
		Receipts:    map[string]Receipt{},
		Generations: map[string]uint64{"mail": 1},
		Connections: map[string]ConnectionBinding{
			"mail": {Connection: "mail", Account: "acct-1", Generation: 1},
		},
		Sources: map[string]uint64{
			legacySecretKey: 1,
			hashedKeepKey:   2,
		},
		TaskRevisions: map[string]int64{},
	}
	encoded, err := json.Marshal(rawState)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(storePath, append(encoded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := Open(storePath)
	if err != nil {
		t.Fatalf("Open migrated actions.json: %v", err)
	}

	// 1. Legacy plaintext key must be wiped immediately from actions.json on disk.
	diskBytes, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(diskBytes), "LEGACY_POLICY_SECRET_909") {
		t.Fatalf("actions.json retained legacy plaintext source key on disk:\n%s", string(diskBytes))
	}

	// 2. Pre-upgrade legacy action must fail closed with ErrStale on Proposal and Execute (even with unexpired Approval!).
	if dec, _, err := s.Proposal(legacyAct); dec != Denied || !errors.Is(err, ErrStale) {
		t.Fatalf("Proposal(legacyAct) = (%q, %v), want (denied, ErrStale)", dec, err)
	}
	executed := false
	if _, err := s.Execute("intent-legacy", legacyAct, func(string) (string, error) {
		executed = true
		return "sent", nil
	}); !errors.Is(err, ErrStale) || executed {
		t.Fatalf("Execute(legacyAct) = (%v, executed=%v), want (ErrStale, false)", err, executed)
	}

	// 3. Valid hashed-key grant and source version remain intact.
	if dec, _, err := s.Proposal(hashedAct); dec != Authorized || err != nil {
		t.Fatalf("Proposal(hashedAct) = (%q, %v), want (authorized, nil)", dec, err)
	}
}
