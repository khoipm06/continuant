package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	coordMaxDecisionsPerReview = 6
	coordMaxEvidenceBytes      = 12 * 1024
	coordMaxGoalLen            = 4096
	coordMinIntervalSec        = 60
	coordMaxIntervalSec        = 604800
	coordMaxDeviceTextBytes    = 8192
	coordMaxDeviceErrorBytes   = 1024
	coordMinTokenBytes         = 24
	coordMinErrorBackoff       = 100 * time.Millisecond
	coordMaxErrorBackoff       = 5 * time.Second
	coordIdleZeroWaitFloor     = 10 * time.Millisecond
)

var (
	errRunSuperseded  = errors.New("review superseded or cancelled")
	errReviewTimedOut = errors.New("review timed out")
)

type dispatchStatus int

const (
	dispatchIdle dispatchStatus = iota
	dispatchSaturated
	dispatchError
)

func (s *Server) Start() {
	s.startOnce.Do(func() {
		s.wg.Add(1)
		go s.schedulerLoop()
		s.wake()
	})
}

func (s *Server) Close() {
	s.closeOnce.Do(func() {
		s.cancel()
		s.wg.Wait()
	})
}

func (s *Server) wake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *Server) registerRun(goalID string, rev int64, cancel context.CancelCauseFunc) bool {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if rev < s.minRev[goalID] {
		return false
	}
	if s.activeRuns[goalID] == nil {
		s.activeRuns[goalID] = make(map[int64]context.CancelCauseFunc)
	}
	s.activeRuns[goalID][rev] = cancel
	return true
}

func (s *Server) unregisterRun(goalID string, rev int64) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if runs := s.activeRuns[goalID]; runs != nil {
		delete(runs, rev)
		if len(runs) == 0 {
			delete(s.activeRuns, goalID)
		}
	}
}

func (s *Server) cancelGoalRunsBefore(goalID string, minKeepRev int64) {
	s.runMu.Lock()
	if minKeepRev > s.minRev[goalID] {
		s.minRev[goalID] = minKeepRev
	}
	var cancels []context.CancelCauseFunc
	if runs := s.activeRuns[goalID]; runs != nil {
		for rev, c := range runs {
			if rev < minKeepRev {
				cancels = append(cancels, c)
				delete(runs, rev)
			}
		}
		if len(runs) == 0 {
			delete(s.activeRuns, goalID)
		}
	}
	s.runMu.Unlock()

	for _, c := range cancels {
		c(errRunSuperseded)
	}
}

func (s *Server) pruneMinRev() {
	s.runMu.Lock()
	if len(s.minRev) <= coordMaxGoals*2 {
		s.runMu.Unlock()
		return
	}
	candidates := make([]string, 0, len(s.minRev))
	for id := range s.minRev {
		if len(s.activeRuns[id]) == 0 {
			candidates = append(candidates, id)
		}
	}
	s.runMu.Unlock()

	for _, id := range candidates {
		if s.store.HasGoal(id) {
			continue
		}
		s.runMu.Lock()
		if len(s.activeRuns[id]) == 0 {
			delete(s.minRev, id)
		}
		s.runMu.Unlock()
	}
}

func (s *Server) schedulerLoop() {
	defer s.wg.Done()

	var timer *time.Timer
	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer = nil
		}
	}
	defer stopTimer()

	var errStreak int
	for {
		status := s.dispatchDue()
		s.pruneMinRev()

		stopTimer()
		var timerCh <-chan time.Time
		switch status {
		case dispatchSaturated:
			errStreak = 0
			// All worker slots are busy; wait for a running worker to finish and signal wakeCh.
		case dispatchError:
			errStreak++
			backoff := coordMinErrorBackoff
			for i := 1; i < errStreak && backoff < coordMaxErrorBackoff; i++ {
				backoff *= 2
			}
			if backoff > coordMaxErrorBackoff {
				backoff = coordMaxErrorBackoff
			}
			timer = time.NewTimer(backoff)
			timerCh = timer.C
		case dispatchIdle:
			errStreak = 0
			if nextAt, ok := s.store.NextWakeTime(); ok {
				wait := nextAt.Sub(s.now().UTC())
				if wait <= 0 {
					wait = coordIdleZeroWaitFloor
				}
				if wait > time.Minute {
					wait = time.Minute
				}
				timer = time.NewTimer(wait)
				timerCh = timer.C
			}
		}

		select {
		case <-s.ctx.Done():
			return
		case <-s.wakeCh:
			if status == dispatchError {
				select {
				case <-s.ctx.Done():
					return
				case <-timerCh:
				}
			}
		case <-timerCh:
		}
	}
}

func (s *Server) dispatchDue() dispatchStatus {
	for {
		if s.ctx.Err() != nil {
			return dispatchIdle
		}
		select {
		case s.sem <- struct{}{}:
		default:
			return dispatchSaturated
		}

		rec, ok, err := s.store.ClaimDueGoal()
		if err != nil {
			<-s.sem
			log.Printf("continuant: claim due goal: %v", err)
			return dispatchError
		}
		if !ok {
			<-s.sem
			return dispatchIdle
		}

		runBaseCtx, cancelUser := context.WithCancelCause(s.ctx)
		runCtx, cancelTimeout := context.WithTimeoutCause(runBaseCtx, s.reviewTimeout, errReviewTimedOut)
		if !s.registerRun(rec.ID, rec.Revision, cancelUser) {
			cancelTimeout()
			cancelUser(errRunSuperseded)
			<-s.sem
			continue
		}
		s.wg.Add(1)
		go func(g GoalRecord, ctx context.Context, cancelTO context.CancelFunc, cancelUsr context.CancelCauseFunc) {
			defer s.wg.Done()
			defer func() {
				cancelTO()
				cancelUsr(nil)
				s.unregisterRun(g.ID, g.Revision)
				<-s.sem
				s.wake()
			}()
			s.runGoalReview(ctx, g)
		}(rec, runCtx, cancelTimeout, cancelUser)
	}
}

func (s *Server) handleRunCtxErr(ctx context.Context, g GoalRecord) bool {
	if ctx.Err() == nil {
		return false
	}
	if s.ctx.Err() != nil || errors.Is(context.Cause(ctx), errRunSuperseded) {
		return true
	}
	if errors.Is(context.Cause(ctx), errReviewTimedOut) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		s.commitFailure(g.ID, g.Revision, "review timed out")
		return true
	}
	s.commitFailure(g.ID, g.Revision, fmt.Sprintf("review cancelled: %v", context.Cause(ctx)))
	return true
}

func (s *Server) runGoalReview(ctx context.Context, g GoalRecord) {
	var session ReviewSession
	if g.Session != nil {
		session = *g.Session
	}
	session.Evidence = coordTruncateUTF8(session.Evidence, coordMaxEvidenceBytes)

	if g.URL != "" && !session.InitialFetched {
		if s.handleRunCtxErr(ctx, g) {
			return
		}
		stepCtx, cancel := context.WithTimeout(ctx, s.stepTimeout)
		pageText, err := s.fetchPageFn(stepCtx, g.URL)
		cancel()
		if err != nil {
			if s.handleRunCtxErr(ctx, g) {
				return
			}
			s.commitFailure(g.ID, g.Revision, fmt.Sprintf("fetch initial url: %v", err))
			return
		}
		session.Evidence = coordAppendEvidence(session.Evidence, "source "+g.URL, pageText)
		session.InitialFetched = true
		session.Completed = append(session.Completed, Decision{Action: "browse", Text: g.URL})
	}

	for session.Steps < coordMaxDecisionsPerReview {
		if s.handleRunCtxErr(ctx, g) {
			return
		}
		session.Steps++
		evidence := coordTruncateUTF8(session.Evidence, coordMaxEvidenceBytes)

		stepCtx, cancel := context.WithTimeout(ctx, s.stepTimeout)
		tools := plannerTools{
			Read:      g.Device && s.deviceToken != "",
			Browse:    g.URL != "" && !session.LocalEvidence && g.Result == "" && len(g.History) == 0,
			Completed: session.Completed,
		}
		previous := g.Result
		// Historical reports cannot establish the current state of an offline file.
		if g.Device && g.URL == "" && !session.LocalEvidence {
			previous = ""
			tools.RequireRead = g.ReportEvidence != ""
			if tools.RequireRead && !tools.Read {
				cancel()
				s.commitFailure(g.ID, g.Revision, "cannot refresh paired evidence: no device token configured")
				return
			}
		}
		dec, err := s.decideFn(stepCtx, g.Goal, evidence, previous, tools)
		cancel()
		if err != nil {
			if s.handleRunCtxErr(ctx, g) {
				return
			}
			s.commitFailure(g.ID, g.Revision, fmt.Sprintf("planner error: %v", err))
			return
		}
		if s.handleRunCtxErr(ctx, g) {
			return
		}

		action := strings.TrimSpace(dec.Action)
		switch action {
		case "report":
			text := strings.TrimSpace(dec.Text)
			if text == "" {
				s.commitFailure(g.ID, g.Revision, "planner returned empty report")
				return
			}
			if _, err := s.store.CommitReport(g.ID, g.Revision, text, evidence); err != nil {
				log.Printf("continuant: commit report for %s: %v", g.ID, err)
			}
			return

		case "wait":
			if _, err := s.store.CommitWait(g.ID, g.Revision); err != nil {
				log.Printf("continuant: commit wait for %s: %v", g.ID, err)
			}
			return

		case "browse":
			if g.URL == "" {
				s.commitFailure(g.ID, g.Revision, "cannot browse: goal has no configured url")
				return
			}
			browseURL, err := coordSameOriginHTTPS(g.URL, dec.Text)
			if err != nil {
				s.commitFailure(g.ID, g.Revision, fmt.Sprintf("cannot browse: %v", err))
				return
			}
			hasPrivateContext := session.LocalEvidence || g.Result != "" || len(g.History) > 0
			if hasPrivateContext {
				if !webSameResource(g.URL, browseURL) {
					s.commitFailure(g.ID, g.Revision, "cannot browse: only the configured goal url may be fetched when local evidence or a prior report is present")
					return
				}
				browseURL = g.URL
			}
			if session.Steps >= coordMaxDecisionsPerReview {
				s.commitFailure(g.ID, g.Revision, fmt.Sprintf("review exceeded maximum %d decisions", coordMaxDecisionsPerReview))
				return
			}
			stepCtx, cancel := context.WithTimeout(ctx, s.stepTimeout)
			pageText, err := s.fetchPageFn(stepCtx, browseURL)
			cancel()
			if err != nil {
				if s.handleRunCtxErr(ctx, g) {
					return
				}
				s.commitFailure(g.ID, g.Revision, fmt.Sprintf("browse url: %v", err))
				return
			}
			session.Evidence = coordAppendEvidence(session.Evidence, "browse "+browseURL, pageText)
			session.Completed = append(session.Completed, Decision{Action: "browse", Text: browseURL})

		case "read":
			if !g.Device {
				s.commitFailure(g.ID, g.Revision, "cannot read: "+errDeviceNotAllowed.Error())
				return
			}
			if s.deviceToken == "" {
				s.commitFailure(g.ID, g.Revision, "cannot read: no device token configured")
				return
			}
			relPath, err := coordValidateReadPath(dec.Text)
			if err != nil {
				s.commitFailure(g.ID, g.Revision, fmt.Sprintf("cannot read: %v", err))
				return
			}
			if session.Steps >= coordMaxDecisionsPerReview {
				s.commitFailure(g.ID, g.Revision, fmt.Sprintf("review exceeded maximum %d decisions", coordMaxDecisionsPerReview))
				return
			}
			if _, _, err := s.store.CommitWaitingJob(g.ID, g.Revision, session, relPath); err != nil {
				log.Printf("continuant: commit waiting job for %s: %v", g.ID, err)
				if errors.Is(err, errDeviceNotAllowed) {
					s.commitFailure(g.ID, g.Revision, fmt.Sprintf("cannot read: %v", err))
				}
			}
			return

		default:
			s.commitFailure(g.ID, g.Revision, fmt.Sprintf("unsupported planner action %q", action))
			return
		}
	}

	s.commitFailure(g.ID, g.Revision, fmt.Sprintf("review exceeded maximum %d decisions", coordMaxDecisionsPerReview))
}

func (s *Server) commitFailure(id string, rev int64, msg string) {
	if _, err := s.store.CommitFailure(id, rev, msg); err != nil {
		log.Printf("continuant: commit failure for %s: %v", id, err)
	}
}

func coordValidateGoalURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	u, err := validatePublicHTTPSURL(s)
	if err != nil {
		return "", err
	}
	u.Scheme = "https"
	return u.String(), nil
}

func coordSameOriginHTTPS(goalRaw, targetRaw string) (string, error) {
	gu, err := validatePublicHTTPSURL(goalRaw)
	if err != nil {
		return "", errors.New("goal has no valid https url")
	}
	tu, err := validatePublicHTTPSURL(targetRaw)
	if err != nil {
		return "", fmt.Errorf("browse url invalid: %w", err)
	}

	if !webSameOrigin(gu, tu) {
		return "", errors.New("url origin does not match goal url")
	}
	tu.Scheme = "https"
	return tu.String(), nil
}

func coordValidateReadPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "." {
		return p, nil
	}
	if _, err := deviceValidateRelPath(p); err != nil {
		return "", err
	}
	return p, nil
}

func coordAppendEvidence(existing, label, content string) string {
	chunk := fmt.Sprintf("[%s]\n%s", label, strings.TrimSpace(content))
	if existing == "" {
		return coordTruncateUTF8(chunk, coordMaxEvidenceBytes)
	}

	const sep = "\n\n"
	if len(existing)+len(sep)+len(chunk) <= coordMaxEvidenceBytes {
		return existing + sep + chunk
	}
	if len(chunk) >= coordMaxEvidenceBytes {
		return coordTruncateUTF8(chunk, coordMaxEvidenceBytes)
	}

	const prefix = "...\n"
	budget := coordMaxEvidenceBytes - len(chunk) - len(sep) - len(prefix)
	if budget <= 0 {
		return chunk
	}
	tail := coordTailUTF8(existing, budget)
	if tail == "" {
		return chunk
	}
	return prefix + tail + sep + chunk
}

func coordTruncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func coordTailUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

func coordNormalizeReport(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.TrimSpace(s)
}

func coordTokensEqual(got, want string) bool {
	if got == "" || want == "" {
		return false
	}
	hGot := sha256.Sum256([]byte(got))
	hWant := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(hGot[:], hWant[:]) == 1
}
