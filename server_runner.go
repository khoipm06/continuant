package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	coordMaxDecisionsPerReview  = 6
	coordMaxEvidenceBytes       = 12 * 1024
	coordMaxSourceExcerptBytes  = 8192
	coordMaxPromptMessagesBytes = 8192
	coordMaxGoalLen             = 4096
	coordMinIntervalSec         = 60
	coordMaxIntervalSec         = 604800
	coordMaxDeviceTextBytes     = 8192
	coordMaxDeviceErrorBytes    = 1024
	coordMinTokenBytes          = 24
	coordMinErrorBackoff        = 100 * time.Millisecond
	coordMaxErrorBackoff        = 5 * time.Second
	coordIdleZeroWaitFloor      = 10 * time.Millisecond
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
		if s.desktop != nil {
			s.desktop.StopAll("server closing")
		}
		if s.isoDesktopDriver != nil {
			_ = s.isoDesktopDriver.Close()
		}
		if s.browserSessions != nil {
			s.browserSessions.StopAll("server closing")
		}
		if s.browserBroker != nil {
			s.browserBroker.StopAll("server closing")
		}
		if s.usesDefaultBrowserBroker {
			defaultBrowserBroker.StopAll("server closing")
		}
		if s.ambient != nil {
			s.ambient.Close()
		}
		if s.ambientReceiver != nil {
			_ = s.ambientReceiver.SetEnabled(false)
		}
		if s.controlHub != nil {
			s.controlHub.Stop("server closing")
		}
		if s.media != nil {
			_ = s.media.Close()
		}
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
		initDeferred := s.tickInitiative()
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
			if nextAt, ok := s.nextWakeTime(initDeferred); ok {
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

func (s *Server) nextWakeTime(initDeferred bool) (time.Time, bool) {
	nextAt, ok := s.store.NextWakeTime()
	_, paused := s.store.Settings()
	if !paused && s.initiative != nil {
		if initAt, initOK := s.initiative.NextWakeTime(); initOK {
			now := s.now().UTC()
			if initDeferred && !initAt.After(now) {
				initAt = now.Add(time.Minute)
			}
			if !ok || initAt.Before(nextAt) {
				nextAt = initAt
				ok = true
			}
		}
	}
	return nextAt, ok
}

func (s *Server) tickInitiative() bool {
	if s.initiative == nil || s.ctx.Err() != nil {
		return false
	}
	_, paused := s.store.Settings()
	if paused {
		return false
	}
	now := s.now().UTC()
	res, err := s.initiative.Tick(now, s.deliverInitiativeDigest, s.deliverInitiativeNotification)
	if err != nil {
		log.Printf("continuant: initiative tick: %v", err)
		return true
	}
	return len(res.SkippedDigests) > 0
}

func (s *Server) deliverInitiativeDigest(d ProactiveDigest) error {
	if s.media == nil {
		return nil
	}
	urg := "important"
	for _, it := range d.Items {
		if it.Urgency == UrgencyCritical {
			urg = "critical"
			break
		}
	}
	ev := PushEvent{
		Urgency: urg,
		Tag:     d.DedupeKey,
		View:    "inbox",
	}
	if ev.Tag == "" {
		ev.Tag = "digest:" + d.ID
	}
	if s.initiative != nil && s.initiative.Attention().LockScreenShowPrivate {
		ev.PrivateTitle = fmt.Sprintf("%s digest (%s)", d.Kind, d.Workspace)
		ev.PrivateBody = d.LockScreenPreview
	}
	_, err := s.media.NotifyPush(s.ctx, ev)
	return err
}

func (s *Server) deliverInitiativeNotification(n InitiativeNotification) error {
	if s.media == nil {
		return nil
	}
	urg := strings.TrimSpace(string(n.Urgency))
	if urg == "" {
		urg = "important"
	}
	ev := PushEvent{
		Urgency: urg,
		Tag:     n.DedupeKey,
		View:    "inbox",
	}
	if ev.Tag == "" {
		ev.Tag = "notify:" + n.ID
	}
	if s.initiative != nil && s.initiative.Attention().LockScreenShowPrivate {
		ev.PrivateTitle = n.Title
		ev.PrivateBody = n.LockScreenPreview
	}
	_, err := s.media.NotifyPush(s.ctx, ev)
	return err
}

func (s *Server) assistantMemoryEvidence(g GoalRecord, query string) (string, map[string]uint64) {
	ws := strings.TrimSpace(g.Workspace)
	if ws == "" || s.memory == nil {
		return "", nil
	}
	res, err := memoryRetrieveForAssistant(s.memory, AssistantRetrievalRequest{
		Workspace:          ws,
		Subject:            retrievalDefaultSubject,
		Query:              query,
		Audience:           retrievalAudienceOwner,
		IncludeDerived:     true,
		IncludeCommitments: true,
	})
	if err != nil {
		return "", nil
	}
	if strings.TrimSpace(res.PromptContext) == "" && strings.TrimSpace(query) != "" {
		res, err = memoryRetrieveForAssistant(s.memory, AssistantRetrievalRequest{
			Workspace:          ws,
			Subject:            retrievalDefaultSubject,
			Audience:           retrievalAudienceOwner,
			IncludeDerived:     true,
			IncludeCommitments: true,
		})
		if err != nil {
			return "", nil
		}
	}
	ctxText := strings.TrimSpace(res.PromptContext)
	if ctxText == "" {
		return "", nil
	}
	return ctxText, cloneSourceVersions(res.SourceVersions)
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

		rec, ok, err := s.store.ClaimDueGoalWithAttempt(s.reviewTimeout, s.jobLease)
		if err != nil {
			<-s.sem
			log.Printf("continuant: claim due goal: %v", err)
			return dispatchError
		}
		if !ok {
			<-s.sem
			return dispatchIdle
		}

		timeout := s.reviewTimeout
		if rec.Attempt != nil && !rec.Attempt.Deadline.IsZero() {
			rem := rec.Attempt.Deadline.Sub(s.now().UTC())
			if rem <= 0 {
				s.commitFailure(rec.ID, rec.Revision, "review timed out")
				<-s.sem
				continue
			}
			if rem < timeout {
				timeout = rem
			}
		}

		runBaseCtx, cancelUser := context.WithCancelCause(s.ctx)
		runCtx, cancelTimeout := context.WithTimeoutCause(runBaseCtx, timeout, errReviewTimedOut)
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
		session.Completed = append([]Decision(nil), session.Completed...)
		session.MemorySourceVersions = cloneSourceVersions(g.Session.MemorySourceVersions)
	}
	session.Evidence = coordTruncateUTF8(session.Evidence, coordMaxEvidenceBytes)
	memSourceVersions := cloneSourceVersions(session.MemorySourceVersions)
	if len(memSourceVersions) > 0 && s.memory != nil {
		if mh, ok := memoryHandlerFromHTTP(s.memory); ok {
			if err := mh.CheckSourceVersions(memSourceVersions); err != nil {
				s.commitFailure(g.ID, g.Revision, "review aborted: memory source changed or forgotten")
				return
			}
		}
	}

	maxSteps := g.effectiveMaxSteps()
	if g.Attempt != nil && g.Attempt.MaxSteps > 0 {
		maxSteps = g.Attempt.MaxSteps
	}

	if g.URL != "" && !g.OpenPage && !session.InitialFetched {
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
		if applied, err := s.store.CheckpointSession(g.ID, g.Revision, session); err != nil {
			log.Printf("continuant: checkpoint initial fetch for %s: %v", g.ID, err)
		} else if !applied {
			return
		}
	}

	if g.Browser && !session.BrowserFetched {
		if s.handleRunCtxErr(ctx, g) {
			return
		}
		if s.store.IsConnectionRevoked("browser") {
			s.commitFailure(g.ID, g.Revision, "cannot read browser: browser connection revoked")
			return
		}
		if os.Getenv(browserTokenEnvVar) == "" {
			s.commitFailure(g.ID, g.Revision, "cannot read browser: browser is not configured")
			return
		}
		stepCtx, cancel := context.WithTimeout(ctx, s.stepTimeout)
		browserText, err := s.browserEvidence(stepCtx, g)
		cancel()
		if err != nil {
			if s.handleRunCtxErr(ctx, g) {
				return
			}
			msg := brainScrubSecrets(err.Error(), os.Getenv("CONTINUANT_BROWSER_TOKEN"))
			if msg == "" {
				msg = "unavailable"
			}
			if !g.Once && coordIsTempBrowserErr(err) {
				s.commitRetryWait(g.ID, g.Revision, "browser unavailable: "+msg)
				return
			}
			s.commitFailure(g.ID, g.Revision, "read browser: "+msg)
			return
		}
		browserText = coordTruncateUTF8(strings.TrimSpace(browserText), coordMaxSourceExcerptBytes)
		if browserText == "" {
			browserText = "(empty)"
		}
		session.Evidence = coordAppendEvidence(session.Evidence, "browser", browserText)
		session.BrowserFetched = true
		session.PrivateEvidence = true
		if applied, err := s.store.CheckpointSession(g.ID, g.Revision, session); err != nil {
			log.Printf("continuant: checkpoint browser evidence for %s: %v", g.ID, err)
		} else if !applied {
			return
		}
	}

	activeGoal, priorMessages, unansweredFollowUp := coordGoalPromptContext(g)

	for session.Steps < maxSteps {
		if s.handleRunCtxErr(ctx, g) {
			return
		}
		session.Steps++
		evidence := coordTruncateUTF8(session.Evidence, coordMaxEvidenceBytes)
		memCtx, stepSV := s.assistantMemoryEvidence(g, activeGoal)
		if memCtx != "" {
			evidence = coordAppendEvidence(evidence, "memory", memCtx)
		}
		if len(stepSV) > 0 {
			memSourceVersions = mergeSourceVersions(memSourceVersions, stepSV)
			session.MemorySourceVersions = cloneSourceVersions(memSourceVersions)
		}
		profile := s.store.Profile()
		if profile != "" || priorMessages != "" {
			session.PrivateEvidence = true
		}
		privateEvidence := session.PrivateEvidence || memCtx != ""
		hasPrivateContext := session.LocalEvidence || privateEvidence || g.Result != "" || len(g.History) > 0

		stepCtx, cancel := context.WithTimeout(ctx, s.stepTimeout)
		tools := plannerTools{
			Profile:   profile,
			Messages:  priorMessages,
			Once:      g.Once,
			Read:      g.Device && s.deviceToken != "" && !s.store.IsConnectionRevoked("device"),
			Browse:    g.URL != "" && !hasPrivateContext,
			Completed: session.Completed,
		}
		previous := g.Result
		// Historical reports cannot establish the current state of an offline file.
		if !unansweredFollowUp && g.Device && g.URL == "" && !g.Browser && !session.LocalEvidence {
			previous = ""
			tools.RequireRead = g.ReportEvidence != "" || g.Result != "" || len(g.History) > 0
			if tools.RequireRead && priorMessages != "" {
				var instructions []GoalMessage
				for _, m := range g.Messages {
					if m.Role == "user" {
						instructions = append(instructions, m)
					}
				}
				tools.Messages = coordSerializePriorMessages(instructions, coordMaxPromptMessagesBytes)
			}
			if tools.RequireRead && !tools.Read {
				cancel()
				s.commitFailure(g.ID, g.Revision, "cannot refresh paired evidence: no device token configured")
				return
			}
		}
		dec, err := s.decideFn(stepCtx, activeGoal, evidence, previous, tools)
		cancel()
		if err != nil {
			if s.handleRunCtxErr(ctx, g) {
				return
			}
			if coordIsTempInferenceErr(err) {
				if session.Steps > 0 {
					session.Steps--
				}
				session.InferenceRetries++
				if session.InferenceRetries > coordMaxInferenceRetries {
					detail := brainScrubSecrets(err.Error(), os.Getenv("CONTINUANT_API_KEY"))
					if detail == "" {
						detail = errModelUnavailable.Error()
					}
					s.commitFailure(g.ID, g.Revision, fmt.Sprintf("model temporarily unavailable after %d retries: %s", coordMaxInferenceRetries, detail))
					return
				}
				delay := coordInferenceRetryDelay(session.InferenceRetries)
				msg := fmt.Sprintf("Model temporarily unavailable. Retrying automatically (attempt %d/%d).", session.InferenceRetries, coordMaxInferenceRetries)
				if _, err := s.store.CommitInferenceRetry(g.ID, g.Revision, session, msg, delay); err != nil {
					log.Printf("continuant: defer review for %s: %v", g.ID, err)
				}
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
			var validateMemory func() error
			if len(memSourceVersions) > 0 && s.memory != nil {
				if mh, ok := memoryHandlerFromHTTP(s.memory); ok {
					svSnapshot := cloneSourceVersions(memSourceVersions)
					validateMemory = func() error {
						return mh.CheckSourceVersions(svSnapshot)
					}
				}
			}
			if _, err := s.store.CommitReportWithSources(g.ID, g.Revision, text, evidence, memSourceVersions, validateMemory); err != nil {
				if errors.Is(err, ErrStaleSource) {
					s.commitFailure(g.ID, g.Revision, "review aborted: memory source changed or forgotten during review")
					return
				}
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
			if privateEvidence {
				s.commitFailure(g.ID, g.Revision, "cannot browse: model-selected browse is disabled when private context is present")
				return
			}
			if hasPrivateContext {
				if !webSameResource(g.URL, browseURL) {
					s.commitFailure(g.ID, g.Revision, "cannot browse: only the configured goal url may be fetched when local evidence or a prior report is present")
					return
				}
				browseURL = g.URL
			}
			if session.Steps >= maxSteps {
				s.commitFailure(g.ID, g.Revision, fmt.Sprintf("review exceeded maximum %d decisions", maxSteps))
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
			if applied, err := s.store.CheckpointSession(g.ID, g.Revision, session); err != nil {
				log.Printf("continuant: checkpoint browse step for %s: %v", g.ID, err)
			} else if !applied {
				return
			}

		case "read":
			if !g.Device {
				s.commitFailure(g.ID, g.Revision, "cannot read: "+errDeviceNotAllowed.Error())
				return
			}
			if s.store.IsConnectionRevoked("device") {
				s.commitFailure(g.ID, g.Revision, "cannot read: device connection revoked")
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
			if session.Steps >= maxSteps {
				s.commitFailure(g.ID, g.Revision, fmt.Sprintf("review exceeded maximum %d decisions", maxSteps))
				return
			}
			if _, _, err := s.store.CommitWaitingJob(g.ID, g.Revision, session, relPath); err != nil {
				log.Printf("continuant: commit waiting job for %s: %v", g.ID, err)
				if errors.Is(err, errDeviceNotAllowed) || errors.Is(err, errConnectionRevoked) {
					s.commitFailure(g.ID, g.Revision, fmt.Sprintf("cannot read: %v", err))
				}
			}
			return

		default:
			s.commitFailure(g.ID, g.Revision, fmt.Sprintf("unsupported planner action %q", action))
			return
		}
	}

	s.commitFailure(g.ID, g.Revision, fmt.Sprintf("review exceeded maximum %d decisions", maxSteps))
}

type SpecialistTask struct {
	Name   string
	Budget int
	Run    func(ctx context.Context, budget int) (summary string, usedSteps int, err error)
}

type SpecialistResult struct {
	ID        string
	Name      string
	Committed bool
	UsedSteps int
	Summary   string
	Err       error
}

// RunSpecialists executes bounded parallel specialists sharing the parent attempt's durable budget.
// Parent cancellation, pause, or revision supersession immediately cancels all child contexts and
// prevents stale specialist outputs from committing.
func (s *Server) RunSpecialists(ctx context.Context, g GoalRecord, tasks []SpecialistTask) ([]SpecialistResult, error) {
	if len(tasks) == 0 {
		return nil, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	maxConc := coordDefaultMaxSpecialists
	if g.Attempt != nil && g.Attempt.MaxSpecialists > 0 {
		maxConc = g.Attempt.MaxSpecialists
	} else if g.MaxSpecialists > 0 {
		maxConc = g.MaxSpecialists
	}
	sem := make(chan struct{}, maxConc)
	results := make([]SpecialistResult, len(tasks))
	var wg sync.WaitGroup

	for i, task := range tasks {
		if ctx.Err() != nil {
			results[i] = SpecialistResult{Name: task.Name, Err: ctx.Err()}
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			results[i] = SpecialistResult{Name: task.Name, Err: ctx.Err()}
			continue
		}

		budget := task.Budget
		if budget <= 0 {
			budget = 1
		}
		deadline := time.Time{}
		if dl, ok := ctx.Deadline(); ok {
			deadline = dl
		}
		sp, err := s.store.SpawnSpecialist(g.ID, g.Revision, task.Name, budget, deadline)
		if err != nil {
			<-sem
			results[i] = SpecialistResult{Name: task.Name, Err: err}
			continue
		}

		wg.Add(1)
		go func(idx int, t SpecialistTask, attempt SpecialistAttempt) {
			defer wg.Done()
			defer func() { <-sem }()

			spCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			if !attempt.Deadline.IsZero() {
				rem := attempt.Deadline.Sub(s.now().UTC())
				if rem <= 0 {
					_, _ = s.store.CompleteSpecialist(g.ID, g.Revision, attempt.ID, 0, "", "specialist deadline expired")
					results[idx] = SpecialistResult{ID: attempt.ID, Name: t.Name, Err: errLeaseExpired}
					return
				}
				var cancelTO context.CancelFunc
				spCtx, cancelTO = context.WithTimeout(spCtx, rem)
				defer cancelTO()
			}

			summary, used, runErr := t.Run(spCtx, attempt.Budget)
			if used < 0 {
				used = 0
			}
			if used > attempt.Budget {
				used = attempt.Budget
			}
			errMsg := ""
			if runErr != nil {
				errMsg = runErr.Error()
			}
			committed, commitErr := s.store.CompleteSpecialist(g.ID, g.Revision, attempt.ID, used, summary, errMsg)
			if runErr == nil && commitErr != nil {
				runErr = commitErr
			}
			if !committed && runErr == nil {
				runErr = errRunSuperseded
			}
			results[idx] = SpecialistResult{
				ID:        attempt.ID,
				Name:      t.Name,
				Committed: committed,
				UsedSteps: used,
				Summary:   summary,
				Err:       runErr,
			}
		}(i, task, sp)
	}
	wg.Wait()
	return results, ctx.Err()
}

func (s *Server) commitFailure(id string, rev int64, msg string) {
	if _, err := s.store.CommitFailure(id, rev, msg); err != nil {
		log.Printf("continuant: commit failure for %s: %v", id, err)
	}
}

func (s *Server) commitRetryWait(id string, rev int64, msg string) {
	if _, err := s.store.CommitRetryWait(id, rev, msg); err != nil {
		log.Printf("continuant: commit retry wait for %s: %v", id, err)
	}
}

func coordIsTempBrowserErr(err error) bool {
	return errors.Is(err, errBrowserUnavailable) || errors.Is(err, errBrowserOverloaded) || errors.Is(err, context.DeadlineExceeded)
}

func coordIsTempInferenceErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, errModelUnavailable) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.ETIMEDOUT,
			syscall.ECONNABORTED, syscall.EPIPE, syscall.ENETUNREACH,
			syscall.EHOSTUNREACH, syscall.EAGAIN:
			return true
		}
		if errno == syscall.EWOULDBLOCK {
			return true
		}
	}

	msg := err.Error()
	if code, ok := coordParseProviderHTTPStatus(msg); ok {
		return coordIsTempInferenceHTTPStatus(code)
	}
	if strings.HasPrefix(msg, "model request failed: ") {
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "unexpected redirect from model provider") ||
			strings.Contains(lower, "unsupported protocol scheme") ||
			strings.Contains(lower, "x509:") ||
			strings.Contains(lower, "failed to verify certificate") ||
			strings.Contains(lower, "context canceled") {
			return false
		}
		return true
	}
	if strings.HasPrefix(msg, "read model response: ") {
		return !strings.Contains(strings.ToLower(msg), "context canceled")
	}
	return false
}

func coordParseProviderHTTPStatus(msg string) (int, bool) {
	const prefix = "model provider error (HTTP "
	idx := strings.Index(msg, prefix)
	if idx < 0 {
		return 0, false
	}
	rest := msg[idx+len(prefix):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, false
	}
	code, err := strconv.Atoi(rest[:end])
	if err != nil {
		return 0, false
	}
	return code, true
}

func coordIsTempInferenceHTTPStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout,
		http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	}
	return status >= 520 && status <= 529
}

func coordGoalPromptContext(g GoalRecord) (string, string, bool) {
	if len(g.Messages) == 0 {
		return g.Goal, "", false
	}
	lastUserIdx := -1
	for i := len(g.Messages) - 1; i >= 0; i-- {
		if g.Messages[i].Role == "user" {
			lastUserIdx = i
			break
		}
	}
	if lastUserIdx < 0 {
		return g.Goal, "", false
	}
	activeGoal := g.Messages[lastUserIdx].Text
	if lastUserIdx == 0 {
		return activeGoal, "", false
	}
	var prior []GoalMessage
	unansweredFollowUp := lastUserIdx == len(g.Messages)-1
	if unansweredFollowUp {
		prior = g.Messages[:lastUserIdx]
	} else {
		prior = g.Messages
	}
	return activeGoal, coordSerializePriorMessages(prior, coordMaxPromptMessagesBytes), unansweredFollowUp
}

func coordSerializePriorMessages(msgs []GoalMessage, maxBytes int) string {
	if len(msgs) == 0 || maxBytes <= 0 {
		return ""
	}
	format := func(m GoalMessage) string {
		return m.Role + ": " + strings.TrimSpace(m.Text)
	}
	parts := make([]string, len(msgs))
	total := 0
	for i, m := range msgs {
		parts[i] = format(m)
		if i > 0 {
			total += 2
		}
		total += len(parts[i])
	}
	if total <= maxBytes {
		return strings.Join(parts, "\n\n")
	}

	const ellipsis = "\n\n...\n\n"
	if len(parts) == 1 {
		return coordTruncateUTF8(parts[0], maxBytes)
	}
	firstLimit := maxBytes / 4
	if firstLimit < 256 {
		firstLimit = 256
	}
	first := coordTruncateUTF8(parts[0], firstLimit)
	budget := maxBytes - len(first) - len(ellipsis)
	if budget <= 0 {
		return coordTruncateUTF8(parts[len(parts)-1], maxBytes)
	}

	var kept []string
	used := 0
	for i := len(parts) - 1; i >= 1; i-- {
		p := parts[i]
		add := len(p)
		if len(kept) > 0 {
			add += 2
		}
		if used+add > budget {
			if len(kept) == 0 {
				kept = append(kept, coordTruncateUTF8(p, budget))
			}
			break
		}
		kept = append(kept, p)
		used += add
	}
	for i, j := 0, len(kept)-1; i < j; i, j = i+1, j-1 {
		kept[i], kept[j] = kept[j], kept[i]
	}
	return first + ellipsis + strings.Join(kept, "\n\n")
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
