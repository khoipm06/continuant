package policy

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func setup(t *testing.T) (*Store, Action, string) {
	t.Helper()
	s, e := Open(filepath.Join(t.TempDir(), "policy.json"))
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
	path := filepath.Join(t.TempDir(), "policy.json")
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
	dir := t.TempDir()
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
