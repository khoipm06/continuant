package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/khoipm06/continuant/policy"
)

func TestUnconfirmedNavigationSurvivesRestart(t *testing.T) {
	t.Setenv(browserTokenEnvVar, browserTestToken)
	dir := testPrivateDir(t)
	calls := 0
	for i := 0; i < 2; i++ {
		st, e := openStore(dir, time.Now)
		if e != nil {
			t.Fatal(e)
		}
		s, e := newServer(st, ServerConfig{OwnerToken: testOwnerToken, ReadBrowser: func(context.Context, string, string) (string, error) { calls++; return "", errors.New("lost reply") }})
		if e != nil {
			t.Fatal(e)
		}
		_, e = s.browserEvidence(context.Background(), GoalRecord{BrowserBinding: browserBinding(true), ID: "intent", Once: true, OpenPage: true, URL: "https://example.org", Revision: int64(i + 1)})
		s.Close()
		st.Close()
		if !errors.Is(e, policy.ErrUnknownOutcome) || calls != 1 {
			t.Fatalf("iteration %d calls %d error %v", i, calls, e)
		}
	}
}

func TestPairingChangeBlocksExistingBrowserTask(t *testing.T) {
	t.Setenv(browserTokenEnvVar, browserTestToken)
	g := GoalRecord{Browser: true, BrowserBinding: browserBinding(true)}
	t.Setenv(browserTokenEnvVar, browserTestToken+"-replacement")
	s := &Server{readBrowserFn: func(context.Context, string, string) (string, error) {
		t.Fatal("contacted replacement browser")
		return "", nil
	}}
	if _, err := s.browserEvidence(context.Background(), g); !errors.Is(err, policy.ErrStale) {
		t.Fatalf("wanted stale binding, got %v", err)
	}
}

func TestBrowserConnectionRevocationAndStopCancelExtraction(t *testing.T) {
	t.Setenv(browserTokenEnvVar, browserTestToken)
	st, err := openStore(testPrivateDir(t), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	started := make(chan struct{}, 1)
	cancelled := make(chan struct{}, 1)
	s, err := newServer(st, ServerConfig{
		OwnerToken: testOwnerToken,
		ReadBrowser: func(ctx context.Context, query, openURL string) (string, error) {
			started <- struct{}{}
			<-ctx.Done()
			cancelled <- struct{}{}
			return "", ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	binding := browserBinding(true)
	gen := s.currentBrowserGeneration(binding)
	errCh := make(chan error, 1)
	go func() {
		_, err := s.browserEvidence(context.Background(), GoalRecord{
			ID:                "nav-stop-1",
			Browser:           true,
			BrowserBinding:    binding,
			BrowserGeneration: gen,
			Goal:              "inspect active tab",
			Revision:          1,
		})
		errCh <- err
	}()
	<-started

	// Revoking the browser connection cancels the in-flight navigation immediately.
	if _, _, err := st.RevokeConnection("browser"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.actions.RevokeConnection("browser"); err != nil {
		t.Fatal(err)
	}
	s.activity.OnConnectionRevoked("browser")

	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("in-flight browser extraction was not cancelled on revocation")
	}
	if err := <-errCh; err == nil {
		t.Fatal("expected cancellation error")
	}

	// Subsequent browserEvidence call is immediately blocked with ErrStale without calling ReadBrowser.
	if _, err := s.browserEvidence(context.Background(), GoalRecord{
		ID:                "nav-after-revoke",
		Browser:           true,
		BrowserBinding:    binding,
		BrowserGeneration: gen,
		Goal:              "should not run",
		Revision:          2,
	}); !errors.Is(err, policy.ErrStale) {
		t.Fatalf("after revoke err = %v, want ErrStale", err)
	}
}

func TestNavigationTargetLabelOriginOnlyRedacted(t *testing.T) {
	t.Setenv(browserTokenEnvVar, browserTestToken)
	st, err := openStore(testPrivateDir(t), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	s, err := newServer(st, ServerConfig{
		OwnerToken: testOwnerToken,
		ReadBrowser: func(ctx context.Context, query, openURL string) (string, error) {
			return "tab ok", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	binding := browserBinding(true)
	gen := s.currentBrowserGeneration(binding)
	sensitiveURL := "https://alice:hunter2@Docs.Example.Test:8443/private/payroll/2026?access_token=topsecret999&user=ceo#fragment"
	if _, err := s.browserEvidence(context.Background(), GoalRecord{
		ID:                "nav-origin-label",
		Browser:           true,
		Once:              true,
		OpenPage:          true,
		URL:               sensitiveURL,
		BrowserBinding:    binding,
		BrowserGeneration: gen,
		Goal:              "open report",
		Revision:          1,
	}); err != nil {
		t.Fatalf("browserEvidence: %v", err)
	}

	sessions := s.activity.ListSessions()
	if len(sessions) == 0 {
		t.Fatal("expected recorded activity session for navigation")
	}
	lbl := sessions[0].TargetLabel
	if lbl != "https://docs.example.test:8443" {
		t.Fatalf("TargetLabel = %q, want origin-only %q", lbl, "https://docs.example.test:8443")
	}
	for _, leak := range []string{"alice", "hunter2", "payroll", "topsecret999", "ceo", "fragment"} {
		if strings.Contains(lbl, leak) {
			t.Fatalf("TargetLabel leaked %q: %q", leak, lbl)
		}
	}
}
