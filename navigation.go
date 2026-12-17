package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"time"

	"github.com/khoipm06/continuant/policy"
)

func browserBinding(enabled bool) string {
	token := os.Getenv(browserTokenEnvVar)
	if !enabled || token == "" {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte("browser:"+token)))
}

// A one-time page request authorizes one navigation, including across recovery.
// Later reviews may inspect the paired tabs without opening another one.
func (s *Server) browserEvidence(ctx context.Context, g GoalRecord) (string, error) {
	if g.BrowserBinding == "" || g.BrowserBinding != browserBinding(true) {
		return "", policy.ErrStale
	}
	if !g.Once || !g.OpenPage {
		return s.readBrowserFn(ctx, g.Goal, "")
	}
	id := g.ID
	if receipt, err := s.actions.Receipt(id); err == nil {
		if receipt.Status == "pending" {
			return "", policy.ErrUnknownOutcome
		}
		return s.readBrowserFn(ctx, g.Goal, "")
	}
	if err := s.actions.SetConnectionGeneration("browser", 1); err != nil {
		return "", err
	}
	action := policy.Action{Operation: "navigate", Connection: "browser", Generation: 1, Account: g.BrowserBinding, Owner: "owner", Target: fmt.Sprintf("%x", sha256.Sum256([]byte(g.URL))), Payload: id, Revision: g.Revision}
	_, digest, err := s.actions.Proposal(action)
	if err != nil {
		return "", err
	}
	if err = s.actions.ApproveOwner(digest, time.Now().Add(s.stepTimeout)); err != nil {
		return "", err
	}
	var result string
	_, err = s.actions.Execute(id, action, func(string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		text, e := s.readBrowserFn(ctx, g.Goal, g.URL)
		result = text
		return "received", e
	})
	return result, err
}
