package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/khoipm06/continuant/policy"
)

func navigationOriginLabel(rawURL string, secrets ...string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "Paired browser"
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "Paired browser"
	}
	origin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	return policy.Redact(origin, secrets...)
}

func browserBinding(enabled bool) string {
	token := os.Getenv(browserTokenEnvVar)
	if !enabled || token == "" {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte("browser:"+token)))
}

func (s *Server) currentBrowserGeneration(binding string) uint64 {
	if binding == "" {
		return 0
	}
	if s != nil && s.actions != nil {
		if b, ok := s.actions.Connection("browser"); ok {
			if b.Account == binding && !b.Revoked && b.Generation > 0 {
				return b.Generation
			}
		}
		if b, err := s.actions.BindConnection("browser", binding, "Paired browser", "browser", ""); err == nil && b.Generation > 0 {
			return b.Generation
		}
	}
	if s != nil && s.store != nil {
		if c, ok := s.store.GetConnection("browser"); ok && c.Account == binding && !c.Revoked && c.Generation > 0 {
			return c.Generation
		}
	}
	return 1
}

// A one-time page request authorizes one navigation, including across recovery.
// Later reviews may inspect the paired tabs without opening another one.
func (s *Server) browserEvidence(ctx context.Context, g GoalRecord) (string, error) {
	currentBinding := browserBinding(true)
	if g.BrowserBinding == "" || g.BrowserBinding != currentBinding {
		if s.activity != nil && currentBinding != "" {
			gen := s.currentBrowserGeneration(currentBinding)
			s.activity.OnConnectionReplaced("browser", actTargetRef{
				Connection: "browser",
				Account:    currentBinding,
				Generation: gen,
				TargetID:   "browser",
				Label:      "Paired browser",
			})
		}
		return "", policy.ErrStale
	}
	if s.store != nil && s.store.IsConnectionRevoked("browser") {
		return "", policy.ErrStale
	}
	if s.actions != nil {
		if b, ok := s.actions.Connection("browser"); ok {
			if b.Revoked || b.Account != g.BrowserBinding {
				return "", policy.ErrStale
			}
			if g.BrowserGeneration > 0 && b.Generation != g.BrowserGeneration {
				return "", policy.ErrStale
			}
		}
	}

	gen := g.BrowserGeneration
	if gen == 0 {
		gen = s.currentBrowserGeneration(g.BrowserBinding)
	}
	if gen == 0 {
		gen = 1
	}

	navCtx, cancelNav := context.WithCancelCause(ctx)
	defer cancelNav(nil)
	var sessionID string
	if s.activity != nil {
		label := "Paired browser"
		targetID := "browser"
		if g.URL != "" {
			targetID = fmt.Sprintf("%x", sha256.Sum256([]byte(g.URL)))
			label = navigationOriginLabel(g.URL, os.Getenv(browserTokenEnvVar))
		}
		if sess, err := s.activity.StartSession(actStartSessionRequest{
			GoalID:        g.ID,
			Kind:          "browser",
			Connection:    "browser",
			Account:       g.BrowserBinding,
			Generation:    gen,
			TargetID:      targetID,
			TargetLabel:   label,
			AttachControl: false,
		}, s.actions); err == nil {
			sessionID = sess.ID
			s.activity.RegisterSessionCancel(sessionID, cancelNav)
			defer s.activity.UnregisterSessionCancel(sessionID)
		}
	}

	if !g.Once || !g.OpenPage {
		text, err := s.readBrowserFn(navCtx, g.Goal, "")
		if sessionID != "" && s.activity != nil {
			if err == nil {
				s.activity.CompleteSession(sessionID, "Read paired browser tabs")
			} else {
				_, _ = s.activity.StopSession(sessionID, "navigation_failed")
			}
		}
		return text, err
	}

	id := g.ID
	if receipt, err := s.actions.Receipt(id); err == nil {
		if receipt.Status == "pending" {
			return "", policy.ErrUnknownOutcome
		}
		if receipt.Status == "cancelled" {
			return "", policy.ErrRevoked
		}
		text, err := s.readBrowserFn(navCtx, g.Goal, "")
		if sessionID != "" && s.activity != nil && err == nil {
			s.activity.CompleteSession(sessionID, "Read paired browser tabs after completed navigation")
		}
		return text, err
	}

	if b, ok := s.actions.Connection("browser"); ok {
		if b.Revoked || b.Account != g.BrowserBinding || b.Generation != gen {
			return "", policy.ErrStale
		}
	} else if err := s.actions.SetConnectionGeneration("browser", gen); err != nil {
		return "", err
	}

	action := policy.Action{
		TaskID:         g.ID,
		Workspace:      g.Workspace,
		Operation:      "navigate",
		Connection:     "browser",
		Generation:     gen,
		Account:        g.BrowserBinding,
		Device:         "browser",
		Owner:          "owner",
		Target:         fmt.Sprintf("%x", sha256.Sum256([]byte(g.URL))),
		Payload:        id,
		Classification: "private",
		Effect:         true,
		Revision:       g.Revision,
	}
	_, digest, err := s.actions.Proposal(action)
	if err != nil {
		return "", err
	}
	if err = s.actions.ApproveOwner(digest, time.Now().Add(s.stepTimeout)); err != nil {
		return "", err
	}
	var result string
	_, err = s.actions.Execute(id, action, func(string) (string, error) {
		if err := navCtx.Err(); err != nil {
			return "", err
		}
		// Enforce authority and connection binding right at effect time before transport.
		if err := s.actions.VerifyEffect(id, action); err != nil {
			return "", err
		}
		text, e := s.readBrowserFn(navCtx, g.Goal, g.URL)
		result = text
		return "received", e
	})
	if sessionID != "" && s.activity != nil {
		if err == nil {
			s.activity.CompleteSession(sessionID, "Completed one-time browser navigation")
		} else {
			s.activity.RecordEvent("system", "navigation_uncertain", sessionID, "browser", err.Error())
		}
	}
	return result, err
}
