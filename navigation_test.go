package main

import (
	"context"
	"errors"
	"github.com/khoipm06/continuant/policy"
	"testing"
	"time"
)

func TestUnconfirmedNavigationSurvivesRestart(t *testing.T) {
	t.Setenv(browserTokenEnvVar, browserTestToken)
	dir := t.TempDir()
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
