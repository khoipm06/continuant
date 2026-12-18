package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testPrivateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod temp dir: %v", err)
	}
	return dir
}

func TestStoreSingleInstanceAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	base := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	s1, err := openStore(dir, func() time.Time { return base })
	if err != nil {
		t.Fatalf("openStore first: %v", err)
	}
	defer s1.Close()

	if _, err := s1.CreateGoal("Watch releases", "https://example.com/releases", 300, false); err != nil {
		t.Fatalf("CreateGoal: %v", err)
	}

	// Verify owner-private permissions.
	for _, check := range []struct {
		path string
		want os.FileMode
	}{
		{dir, 0o700},
		{filepath.Join(dir, "continuant.lock"), 0o600},
		{filepath.Join(dir, "state.json"), 0o600},
	} {
		info, err := os.Stat(check.path)
		if err != nil {
			t.Fatalf("stat %s: %v", check.path, err)
		}
		if got := info.Mode().Perm(); got != check.want {
			t.Fatalf("%s perm = %o, want %o", check.path, got, check.want)
		}
	}

	// Second instance on the same directory must fail.
	if s2, err := openStore(dir, nil); !errors.Is(err, errStoreLocked) {
		if s2 != nil {
			_ = s2.Close()
		}
		t.Fatalf("second openStore err = %v, want errStoreLocked", err)
	}

	// Closing the first releases the lock.
	if err := s1.Close(); err != nil {
		t.Fatalf("Close first: %v", err)
	}
	s2, err := openStore(dir, func() time.Time { return base })
	if err != nil {
		t.Fatalf("reopen after close: %v", err)
	}
	defer s2.Close()

	goals := s2.ListGoals()
	if len(goals) != 1 || goals[0].Goal != "Watch releases" {
		t.Fatalf("reloaded goals = %+v, want 1 goal", goals)
	}
}

func TestStoreRestartRecovery(t *testing.T) {
	dir := testPrivateDir(t)
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	s, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}

	gRun, err := s.CreateGoal("running goal", "", 300, false)
	if err != nil {
		t.Fatalf("create running goal: %v", err)
	}
	gWait, err := s.CreateGoal("waiting goal", "", 300, true)
	if err != nil {
		t.Fatalf("create waiting goal: %v", err)
	}
	gPause, err := s.CreateGoal("paused goal", "", 300, false)
	if err != nil {
		t.Fatalf("create paused goal: %v", err)
	}
	gFail, err := s.CreateGoal("failed goal", "", 300, false)
	if err != nil {
		t.Fatalf("create failed goal: %v", err)
	}

	if _, _, err := s.PauseGoal(gPause.ID); err != nil {
		t.Fatalf("PauseGoal: %v", err)
	}

	// Claim goals into running, waiting, failed.
	claimed := map[string]GoalRecord{}
	for i := 0; i < 3; i++ {
		rec, ok, err := s.ClaimDueGoal()
		if err != nil || !ok {
			t.Fatalf("ClaimDueGoal %d: ok=%v err=%v", i, ok, err)
		}
		claimed[rec.ID] = rec
	}

	waitRec := claimed[gWait.ID]
	job, applied, err := s.CommitWaitingJob(waitRec.ID, waitRec.Revision, ReviewSession{Steps: 1, Evidence: "prior"}, "notes.md")
	if err != nil || !applied {
		t.Fatalf("CommitWaitingJob: applied=%v err=%v", applied, err)
	}
	failRec := claimed[gFail.ID]
	if applied, err := s.CommitFailure(failRec.ID, failRec.Revision, "boom"); err != nil || !applied {
		t.Fatalf("CommitFailure: applied=%v err=%v", applied, err)
	}
	// gRun remains in running state (simulating crash mid-review).
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen with device configured: running->ready, waiting stays waiting with same job ID, paused/failed preserved.
	now = now.Add(time.Minute)
	s2, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if err := s2.Recover(true); err != nil {
		t.Fatalf("Recover(true): %v", err)
	}

	byID := map[string]GoalView{}
	for _, g := range s2.ListGoals() {
		byID[g.ID] = g
	}
	if byID[gRun.ID].State != coordStateReady {
		t.Fatalf("running goal state = %q, want ready", byID[gRun.ID].State)
	}
	if byID[gWait.ID].State != coordStateWaiting || !byID[gWait.ID].Device || byID[gWait.ID].Pending != "notes.md" || byID[gWait.ID].Next != "" {
		t.Fatalf("waiting goal = %+v, want waiting with device=true, pending=notes.md, next=''", byID[gWait.ID])
	}
	if byID[gPause.ID].State != coordStatePaused {
		t.Fatalf("paused goal state = %q, want paused", byID[gPause.ID].State)
	}
	if byID[gFail.ID].State != coordStateFailed || byID[gFail.ID].Error != "boom" {
		t.Fatalf("failed goal = %+v, want failed/boom", byID[gFail.ID])
	}

	leasedID, leasedPath, ok := s2.LeaseDeviceJob(30 * time.Second)
	if !ok || leasedID != job.ID || leasedPath != "notes.md" {
		t.Fatalf("LeaseDeviceJob after restart = (%q, %q, %v), want (%q, notes.md, true)", leasedID, leasedPath, ok, job.ID)
	}

	// Recover with hasDevice=false fails waiting goal cleanly.
	if err := s2.Recover(false); err != nil {
		t.Fatalf("Recover(false): %v", err)
	}
	for _, g := range s2.ListGoals() {
		if g.ID == gWait.ID {
			if g.State != coordStateFailed || !strings.Contains(g.Error, "device") {
				t.Fatalf("waiting goal without device = %+v, want failed with device error", g)
			}
		}
	}
	_ = s2.Close()
}

func TestStoreDuplicateReportsAndHistoryCap(t *testing.T) {
	dir := testPrivateDir(t)
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	s, err := openStore(dir, func() time.Time { return now })
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer s.Close()

	_, err = s.CreateGoal("track status", "", 60, false)
	if err != nil {
		t.Fatalf("CreateGoal: %v", err)
	}

	commit := func(text string) {
		t.Helper()
		rec, ok, err := s.ClaimDueGoal()
		if err != nil || !ok {
			t.Fatalf("ClaimDueGoal: ok=%v err=%v", ok, err)
		}
		applied, err := s.CommitReport(rec.ID, rec.Revision, text, "")
		if err != nil || !applied {
			t.Fatalf("CommitReport: applied=%v err=%v", applied, err)
		}
		now = now.Add(61 * time.Second)
	}

	commit("Status: green\nAll checks pass.")
	commit("  Status: green\r\nAll checks pass.  ")

	goals := s.ListGoals()
	if len(goals[0].History) != 1 {
		t.Fatalf("duplicate report appended history: len=%d", len(goals[0].History))
	}

	// Exceed history cap and verify bounded retention.
	for i := 0; i < coordMaxHistoryEntries+10; i++ {
		commit("Update " + time.Duration(i).String())
	}
	goals = s.ListGoals()
	if len(goals[0].History) != coordMaxHistoryEntries {
		t.Fatalf("history len = %d, want %d", len(goals[0].History), coordMaxHistoryEntries)
	}
}

func TestStoreCorruptStateReturnsError(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"invalid_json", "{not valid json"},
		{"empty_file", ""},
		{"unsupported_version", `{"version":99,"goals":[]}`},
		{"missing_goal_id", `{"version":1,"goals":[{"goal":"x"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testPrivateDir(t)
			if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(tc.content), 0o600); err != nil {
				t.Fatalf("write corrupt state: %v", err)
			}
			if s, err := openStore(dir, nil); err == nil {
				_ = s.Close()
				t.Fatalf("expected error loading corrupt state (%s), got nil", tc.name)
			}
		})
	}
}

func TestStoreExistingDirPermissionsAndSymlinkRejection(t *testing.T) {
	t.Run("existing_0700_dir_preserved", func(t *testing.T) {
		dir := testPrivateDir(t)
		s, err := openStore(dir, nil)
		if err != nil {
			t.Fatalf("openStore on existing 0700 dir: %v", err)
		}
		_ = s.Close()
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("existing dir perm mutated to %04o, want 0700", info.Mode().Perm())
		}
	})

	t.Run("reject_group_and_world_accessible_dir", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o755, 0o750, 0o775, 0o777} {
			dir := t.TempDir()
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatalf("chmod %04o: %v", mode, err)
			}
			if s, err := openStore(dir, nil); err == nil {
				_ = s.Close()
				t.Fatalf("expected error for dir mode %04o", mode)
			}
			info, err := os.Stat(dir)
			if err != nil {
				t.Fatalf("stat: %v", err)
			}
			if info.Mode().Perm() != mode {
				t.Fatalf("rejected dir perm mutated from %04o to %04o", mode, info.Mode().Perm())
			}
		}
	})

	t.Run("reject_group_and_world_accessible_state_and_lock_files", func(t *testing.T) {
		for _, name := range []string{"state.json", "continuant.lock"} {
			for _, mode := range []os.FileMode{0o644, 0o640} {
				dir := testPrivateDir(t)
				s, err := openStore(dir, nil)
				if err != nil {
					t.Fatalf("openStore: %v", err)
				}
				if _, err := s.CreateGoal("perm-check", "", 300, false); err != nil {
					_ = s.Close()
					t.Fatalf("CreateGoal: %v", err)
				}
				_ = s.Close()
				target := filepath.Join(dir, name)
				if err := os.Chmod(target, mode); err != nil {
					t.Fatalf("chmod %s %04o: %v", name, mode, err)
				}
				if s2, err := openStore(dir, nil); err == nil {
					_ = s2.Close()
					t.Fatalf("expected openStore to reject %s with mode %04o", name, mode)
				}
			}
		}
	})

	t.Run("reject_symlink_dir", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "real")
		if err := os.Mkdir(target, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		link := filepath.Join(root, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if s, err := openStore(link, nil); err == nil {
			_ = s.Close()
			t.Fatal("expected error opening symlink data directory")
		}
		info, err := os.Stat(target)
		if err != nil {
			t.Fatalf("stat target: %v", err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("symlink target perm mutated to %04o", info.Mode().Perm())
		}
	})

	t.Run("reject_dangling_symlink_dir", func(t *testing.T) {
		root := t.TempDir()
		link := filepath.Join(root, "dangling")
		if err := os.Symlink(filepath.Join(root, "missing"), link); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if s, err := openStore(link, nil); err == nil {
			_ = s.Close()
			t.Fatal("expected error opening dangling symlink data directory")
		}
	})

	t.Run("reject_symlink_state_and_lock_files", func(t *testing.T) {
		for _, name := range []string{"state.json", "continuant.lock"} {
			root := t.TempDir()
			dataDir := filepath.Join(root, "data")
			if err := os.Mkdir(dataDir, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			outside := filepath.Join(root, "outside.txt")
			if err := os.WriteFile(outside, []byte(`{"version":1,"goals":[]}`), 0o644); err != nil {
				t.Fatalf("write outside: %v", err)
			}
			if err := os.Symlink(outside, filepath.Join(dataDir, name)); err != nil {
				t.Fatalf("symlink %s: %v", name, err)
			}
			if s, err := openStore(dataDir, nil); err == nil {
				_ = s.Close()
				t.Fatalf("expected error for symlink %s", name)
			}
			info, err := os.Stat(outside)
			if err != nil {
				t.Fatalf("stat outside: %v", err)
			}
			if info.Mode().Perm() != 0o644 {
				t.Fatalf("outside file perm mutated to %04o via symlink %s", info.Mode().Perm(), name)
			}
		}
	})
}

func TestStoreStateSizeLimitAndBoundedHistoryReload(t *testing.T) {
	dir := testPrivateDir(t)
	now := time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC)
	s, err := openStore(dir, func() time.Time { return now })
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}

	// Valid bounded reports stay within per-goal history byte cap and remain reopenable.
	bigReport := strings.Repeat("r", 12000)
	g, err := s.CreateGoal("bounded history goal", "", 60, false)
	if err != nil {
		t.Fatalf("CreateGoal: %v", err)
	}
	for j := 0; j < 12; j++ {
		rec, ok, err := s.ClaimDueGoal()
		if err != nil || !ok {
			t.Fatalf("ClaimDueGoal: ok=%v err=%v", ok, err)
		}
		text := bigReport + strings.Repeat("x", j)
		applied, err := s.CommitReport(rec.ID, rec.Revision, text, "")
		if err != nil || !applied {
			t.Fatalf("CommitReport: applied=%v err=%v", applied, err)
		}
		now = now.Add(61 * time.Second)
	}
	views := s.ListGoals()
	if len(views) != 1 || views[0].ID != g.ID {
		t.Fatalf("unexpected goals: %+v", views)
	}
	totalHistBytes := 0
	for _, h := range views[0].History {
		totalHistBytes += len(h.Text)
	}
	if totalHistBytes > coordMaxHistoryBytesPerGoal {
		t.Fatalf("bounded history bytes = %d, want <= %d", totalHistBytes, coordMaxHistoryBytesPerGoal)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2, err := openStore(dir, func() time.Time { return now })
	if err != nil {
		t.Fatalf("reopen after bounded reports failed: %v", err)
	}
	if len(s2.ListGoals()) != 1 {
		t.Fatalf("reopened goal count = %d, want 1", len(s2.ListGoals()))
	}

	// Exceeding the store's state byte limit must fail saveLocked explicitly
	// without corrupting the valid state already on disk.
	s2.maxStateBytes = 1024
	if _, err := s2.CreateGoal("exceeds-limit", "", 60, false); !errors.Is(err, errStateTooLarge) {
		t.Fatalf("oversized CreateGoal err = %v, want errStateTooLarge", err)
	}
	// In-memory state was rolled back cleanly.
	if len(s2.ListGoals()) != 1 {
		t.Fatalf("failed CreateGoal was not rolled back: count=%d", len(s2.ListGoals()))
	}
	_ = s2.Close()

	// Previously saved state remains cleanly openable.
	s3, err := openStore(dir, func() time.Time { return now })
	if err != nil {
		t.Fatalf("reopen after rejected oversized save failed: %v", err)
	}
	if len(s3.ListGoals()) != 1 {
		t.Fatalf("reopened goal count = %d, want 1", len(s3.ListGoals()))
	}
	_ = s3.Close()
}

func TestStoreDeviceOptInAndGoalViewPendingNext(t *testing.T) {
	dir := testPrivateDir(t)
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	s, err := openStore(dir, func() time.Time { return now })
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}

	gNoDev, err := s.CreateGoal("no device goal", "", 120, false)
	if err != nil {
		t.Fatalf("CreateGoal: %v", err)
	}
	if gNoDev.Device || gNoDev.Pending != "" || gNoDev.Next != "" {
		t.Fatalf("fresh no-device goal = %+v", gNoDev)
	}

	rec, ok, err := s.ClaimDueGoal()
	if err != nil || !ok || rec.ID != gNoDev.ID {
		t.Fatalf("ClaimDueGoal: rec=%+v ok=%v err=%v", rec, ok, err)
	}
	if _, _, err := s.CommitWaitingJob(rec.ID, rec.Revision, ReviewSession{Steps: 1}, "notes.md"); !errors.Is(err, errDeviceNotAllowed) {
		t.Fatalf("CommitWaitingJob without device opt-in err = %v, want errDeviceNotAllowed", err)
	}

	// Completing report moves goal into scheduled waiting with Next timestamp and no Pending path.
	if applied, err := s.CommitReport(rec.ID, rec.Revision, "all good", ""); err != nil || !applied {
		t.Fatalf("CommitReport: applied=%v err=%v", applied, err)
	}
	views := s.ListGoals()
	wantNext := now.Add(120 * time.Second).Format(time.RFC3339)
	if views[0].State != coordStateWaiting || views[0].Pending != "" || views[0].Next != wantNext {
		t.Fatalf("scheduled waiting view = %+v, want pending='', next=%q", views[0], wantNext)
	}

	// Device-enabled goal persists Device=true and exposes Pending path when waiting on device.
	gDev, err := s.CreateGoal("device goal", "", 120, true)
	if err != nil {
		t.Fatalf("CreateGoal: %v", err)
	}
	if !gDev.Device {
		t.Fatalf("expected Device=true, got %+v", gDev)
	}
	rec2, ok, err := s.ClaimDueGoal()
	if err != nil || !ok || rec2.ID != gDev.ID {
		t.Fatalf("ClaimDueGoal 2: rec=%+v ok=%v err=%v", rec2, ok, err)
	}
	if _, applied, err := s.CommitWaitingJob(rec2.ID, rec2.Revision, ReviewSession{Steps: 1}, "daily.md"); err != nil || !applied {
		t.Fatalf("CommitWaitingJob with device opt-in: applied=%v err=%v", applied, err)
	}
	_ = s.Close()

	s2, err := openStore(dir, func() time.Time { return now })
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()

	byID := map[string]GoalView{}
	for _, g := range s2.ListGoals() {
		byID[g.ID] = g
	}
	if !byID[gDev.ID].Device || byID[gDev.ID].Pending != "daily.md" || byID[gDev.ID].Next != "" {
		t.Fatalf("reopened device goal = %+v", byID[gDev.ID])
	}
	if byID[gNoDev.ID].Device || byID[gNoDev.ID].Pending != "" || byID[gNoDev.ID].Next != wantNext {
		t.Fatalf("reopened no-device goal = %+v", byID[gNoDev.ID])
	}
}

func TestUnchangedEvidenceAcrossRestarts(t *testing.T) {
	dir := testPrivateDir(t)
	now := time.Now()
	for i, tc := range []struct {
		page, report string
		count        int
	}{
		{"at 08:00", "Starts at eight.", 1},
		{"", "Starts at eight.", 1},
		{"at 08:00", "The start time is 8 AM.", 1},
		{"at 09:00", "Moved to nine.", 2},
	} {
		db, err := openStore(dir, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if _, err := db.CreateGoal("Track the meeting time", "https://example.org/calendar", 60, false); err != nil {
				t.Fatal(err)
			}
		}
		now = now.Add(time.Minute)
		g, ok, err := db.ClaimDueGoal()
		if !ok || err != nil {
			t.Fatalf("claim %d: %v", i, err)
		}
		if saved, err := db.CommitReport(g.ID, g.Revision, tc.report, tc.page); !saved || err != nil {
			t.Fatalf("save %d: %v", i, err)
		}
		got := db.ListGoals()[0]
		if len(got.History) != tc.count || got.Next == "" || got.History[0].Text != "Starts at eight." {
			t.Fatalf("review %d: %+v", i, got)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDeviceResumptionHasIndependentRevision(t *testing.T) {
	db, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateGoal("Read the plan", "", 300, true); err != nil {
		t.Fatal(err)
	}
	first, ok, err := db.ClaimDueGoal()
	if !ok || err != nil {
		t.Fatal(err)
	}
	job, ok, err := db.CommitWaitingJob(first.ID, first.Revision, ReviewSession{Steps: 1}, "plan.md")
	if !ok || err != nil {
		t.Fatal(err)
	}
	if ok, err := db.CompleteDeviceJob(job.ID, "", "file not found"); err != nil || !ok {
		t.Fatal(err)
	}
	next, ok, err := db.ClaimDueGoal()
	if !ok || err != nil {
		t.Fatal(err)
	}
	if next.Session == nil || !strings.Contains(next.Session.Evidence, "error: file not found") {
		t.Fatal("missing read failure")
	}
	if next.Revision <= first.Revision {
		t.Error("resumed run reuses the old cancellation handle")
	}
	if ok, err := db.CommitFailure(first.ID, first.Revision, "late failure"); ok || err != nil {
		t.Fatalf("old worker changed resumed goal: %v %v", ok, err)
	}
}

func TestFailedSaveReleasesClaim(t *testing.T) {
	for _, action := range []string{"report", "wait", "read", "fail"} {
		t.Run(action, func(t *testing.T) {
			dir := testPrivateDir(t)
			db, err := openStore(dir, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err = db.CreateGoal("Review the notes", "", 300, true); err != nil {
				t.Fatal(err)
			}
			g, ok, err := db.ClaimDueGoal()
			if !ok || err != nil {
				t.Fatal(err)
			}
			if err = os.Chmod(dir, 0777); err != nil {
				t.Fatal(err)
			}
			switch action {
			case "report":
				_, err = db.CommitReport(g.ID, g.Revision, "done", "notes")
			case "wait":
				_, err = db.CommitWait(g.ID, g.Revision)
			case "read":
				_, _, err = db.CommitWaitingJob(g.ID, g.Revision, ReviewSession{}, "notes.txt")
			case "fail":
				_, err = db.CommitFailure(g.ID, g.Revision, "no response")
			}
			if err == nil {
				t.Fatal("saved to unsafe directory")
			}
			if err = os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			v := db.ListGoals()[0]
			if v.State != coordStateFailed || v.Error == "" || v.Pending != "" || v.Result != "" {
				t.Fatalf("orphaned or uncommitted state: %+v", v)
			}
			if _, err := db.ResumeGoal(g.ID); err != nil {
				t.Fatal(err)
			}
			if _, ok, err := db.ClaimDueGoal(); !ok || err != nil {
				t.Fatalf("cannot claim after fixing storage: %v", err)
			}
		})
	}
}

func TestStoreOldStateDefaults(t *testing.T) {
	dir := testPrivateDir(t)
	oldJSON := `{
  "version": 1,
  "goals": [
    {
      "id": "legacy-1",
      "goal": "Track releases",
      "url": "https://example.com/releases",
      "interval": 300,
      "device": false,
      "state": "waiting",
      "created_at": "2026-12-17T10:00:00Z",
      "updated_at": "2026-12-17T10:05:00Z",
      "next_run": "2026-12-17T10:10:00Z",
      "result": "v1.2 released",
      "error": "",
      "history": [{"time": "2026-12-17T10:05:00Z", "text": "v1.2 released"}],
      "revision": 2
    },
    {
      "id": "legacy-2",
      "goal": "Check notes",
      "url": "",
      "interval": 120,
      "device": true,
      "state": "ready",
      "created_at": "2026-12-17T10:01:00Z",
      "updated_at": "2026-12-17T10:01:00Z",
      "next_run": "2026-12-17T10:01:00Z",
      "result": "",
      "error": "",
      "history": [],
      "revision": 1
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(oldJSON), 0o600); err != nil {
		t.Fatalf("write legacy state: %v", err)
	}

	s, err := openStore(dir, nil)
	if err != nil {
		t.Fatalf("openStore legacy: %v", err)
	}
	defer s.Close()

	profile, paused := s.Settings()
	if profile != "" || paused {
		t.Fatalf("legacy settings = (%q, %v), want ('', false)", profile, paused)
	}

	byID := map[string]GoalView{}
	for _, g := range s.ListGoals() {
		byID[g.ID] = g
	}
	g1 := byID["legacy-1"]
	if g1.Once || g1.Browser {
		t.Fatalf("legacy-1 new grant/once flags defaulted wrong: %+v", g1)
	}
	if len(g1.Messages) != 2 || g1.Messages[0].Role != "user" || g1.Messages[0].Text != "Track releases" ||
		g1.Messages[1].Role != "assistant" || g1.Messages[1].Text != "v1.2 released" {
		t.Fatalf("legacy-1 messages = %+v", g1.Messages)
	}
	g2 := byID["legacy-2"]
	if len(g2.Messages) != 1 || g2.Messages[0].Role != "user" || g2.Messages[0].Text != "Check notes" {
		t.Fatalf("legacy-2 messages = %+v", g2.Messages)
	}
}

func TestStoreOnceCompletionFollowUpAndMessageBounds(t *testing.T) {
	dir := testPrivateDir(t)
	now := time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	s, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}

	g, err := s.CreateGoalWithOptions("Draft status update", "", 300, GoalOptions{Once: true})
	if err != nil {
		t.Fatalf("CreateGoalWithOptions: %v", err)
	}
	if !g.Once || g.Interval != 0 || len(g.Messages) != 1 || g.Messages[0].Role != "user" || g.Messages[0].Text != "Draft status update" {
		t.Fatalf("created once goal = %+v", g)
	}

	rec, ok, err := s.ClaimDueGoal()
	if err != nil || !ok {
		t.Fatalf("ClaimDueGoal: ok=%v err=%v", ok, err)
	}
	now = now.Add(time.Minute)
	if applied, err := s.CommitReport(rec.ID, rec.Revision, "Initial draft", "same-evidence"); err != nil || !applied {
		t.Fatalf("CommitReport: applied=%v err=%v", applied, err)
	}

	view := s.ListGoals()[0]
	if view.State != coordStateCompleted || view.Next != "" || view.Pending != "" || len(view.Messages) != 2 {
		t.Fatalf("completed once view = %+v", view)
	}
	if _, ok, err := s.ClaimDueGoal(); err != nil || ok {
		t.Fatalf("completed once goal should not be claimed again: ok=%v err=%v", ok, err)
	}
	if _, ok := s.NextWakeTime(); ok {
		t.Fatal("completed once goal should not have wake time")
	}

	// Restart recovery preserves completed state.
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s2, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	if err := s2.Recover(false); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if got := s2.ListGoals()[0]; got.State != coordStateCompleted || got.Next != "" {
		t.Fatalf("after restart once goal = %+v, want completed", got)
	}

	// Follow-up drops old digest and allows fresh report even with identical evidence.
	now = now.Add(time.Minute)
	fv, _, err := s2.AddGoalMessage(g.ID, "Shorten to one line")
	if err != nil {
		t.Fatalf("AddGoalMessage: %v", err)
	}
	if fv.State != coordStateReady || len(fv.Messages) != 3 || fv.Messages[2].Text != "Shorten to one line" {
		t.Fatalf("after follow-up = %+v", fv)
	}
	rec2, ok, err := s2.ClaimDueGoal()
	if err != nil || !ok {
		t.Fatalf("ClaimDueGoal after follow-up: ok=%v err=%v", ok, err)
	}
	if rec2.ReportEvidence != "" {
		t.Fatalf("ReportEvidence was not dropped on follow-up: %q", rec2.ReportEvidence)
	}
	now = now.Add(time.Minute)
	if applied, err := s2.CommitReport(rec2.ID, rec2.Revision, "Short draft", "same-evidence"); err != nil || !applied {
		t.Fatalf("CommitReport follow-up: applied=%v err=%v", applied, err)
	}
	afterFU := s2.ListGoals()[0]
	if afterFU.State != coordStateCompleted || afterFU.Result != "Short draft" || len(afterFU.Messages) != 4 || len(afterFU.History) != 2 {
		t.Fatalf("after follow-up report = %+v", afterFU)
	}

	// Once goal also completes on CommitWait.
	gw, err := s2.CreateGoalWithOptions("Check once wait", "", 0, GoalOptions{Once: true})
	if err != nil {
		t.Fatalf("CreateGoalWithOptions wait: %v", err)
	}
	recW, ok, err := s2.ClaimDueGoal()
	if err != nil || !ok || recW.ID != gw.ID {
		t.Fatalf("ClaimDueGoal wait: rec=%+v ok=%v err=%v", recW, ok, err)
	}
	if applied, err := s2.CommitWait(recW.ID, recW.Revision); err != nil || !applied {
		t.Fatalf("CommitWait once: applied=%v err=%v", applied, err)
	}
	for _, item := range s2.ListGoals() {
		if item.ID == gw.ID && (item.State != coordStateCompleted || item.Next != "") {
			t.Fatalf("once goal after CommitWait = %+v, want completed with empty next", item)
		}
	}

	// Message bounding always preserves original goal first.
	for i := 0; i < coordMaxMessages+15; i++ {
		now = now.Add(time.Second)
		if _, _, err := s2.AddGoalMessage(g.ID, "follow-up "+time.Duration(i).String()); err != nil {
			t.Fatalf("AddGoalMessage %d: %v", i, err)
		}
	}
	for _, item := range s2.ListGoals() {
		if item.ID == g.ID {
			if len(item.Messages) != coordMaxMessages {
				t.Fatalf("bounded messages len = %d, want %d", len(item.Messages), coordMaxMessages)
			}
			if item.Messages[0].Role != "user" || item.Messages[0].Text != "Draft status update" {
				t.Fatalf("original goal not preserved at messages[0]: %+v", item.Messages[0])
			}
		}
	}
}

func TestStoreGlobalPauseRevocationPersistenceAndIndividualPause(t *testing.T) {
	dir := testPrivateDir(t)
	now := time.Date(2026, 12, 17, 17, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	s, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}

	gRun, _ := s.CreateGoal("running goal", "", 300, false)
	gDev, _ := s.CreateGoal("device goal", "", 300, true)
	gIndPaused, _ := s.CreateGoal("individually paused", "", 300, false)
	if _, _, err := s.PauseGoal(gIndPaused.ID); err != nil {
		t.Fatalf("PauseGoal: %v", err)
	}

	// Claim both active goals; put gDev into waiting with leased PendingJob, keep gRun running.
	recs := map[string]GoalRecord{}
	for i := 0; i < 2; i++ {
		rec, ok, err := s.ClaimDueGoal()
		if err != nil || !ok {
			t.Fatalf("ClaimDueGoal %d: ok=%v err=%v", i, ok, err)
		}
		recs[rec.ID] = rec
	}
	runRec := recs[gRun.ID]
	devRec := recs[gDev.ID]
	job, applied, err := s.CommitWaitingJob(devRec.ID, devRec.Revision, ReviewSession{Steps: 1}, "todo.md")
	if err != nil || !applied {
		t.Fatalf("CommitWaitingJob: applied=%v err=%v", applied, err)
	}
	if leasedID, _, ok := s.LeaseDeviceJob(30 * time.Second); !ok || leasedID != job.ID {
		t.Fatalf("LeaseDeviceJob = (%q, %v), want %q", leasedID, ok, job.ID)
	}

	// Global pause revokes running worker and pending device job without mutating individual pause.
	prof := "Be direct."
	pauseTrue := true
	revoked, resumed, err := s.UpdateSettings(&prof, &pauseTrue)
	if err != nil || resumed {
		t.Fatalf("UpdateSettings pause: resumed=%v err=%v", resumed, err)
	}
	if revoked[gRun.ID] <= runRec.Revision || revoked[gDev.ID] <= devRec.Revision {
		t.Fatalf("revoked revs = %+v, want > runRev=%d and devRev=%d", revoked, runRec.Revision, devRec.Revision)
	}
	if _, ok, err := s.ClaimDueGoal(); err != nil || ok {
		t.Fatalf("ClaimDueGoal while globally paused: ok=%v err=%v", ok, err)
	}
	if _, ok := s.NextWakeTime(); ok {
		t.Fatal("NextWakeTime should be false while globally paused")
	}
	if _, _, ok := s.LeaseDeviceJob(30 * time.Second); ok {
		t.Fatal("LeaseDeviceJob should be false while globally paused")
	}
	if ok, err := s.CommitReport(runRec.ID, runRec.Revision, "late", ""); err != nil || ok {
		t.Fatalf("stale CommitReport while paused = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := s.CompleteDeviceJob(job.ID, "late file", ""); err != nil || ok {
		t.Fatalf("revoked CompleteDeviceJob while paused = (%v, %v), want (false, nil)", ok, err)
	}

	// Restart while globally paused: pause and profile persist, nothing dispatches.
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s2, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	if err := s2.Recover(true); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	gotProf, gotPaused := s2.Settings()
	if gotProf != prof || !gotPaused {
		t.Fatalf("settings after restart = (%q, %v), want (%q, true)", gotProf, gotPaused, prof)
	}
	if _, ok, err := s2.ClaimDueGoal(); err != nil || ok {
		t.Fatalf("ClaimDueGoal after restart while paused: ok=%v err=%v", ok, err)
	}

	// Global resume: individual pause survives, and pre-pause revisions/jobs remain permanently revoked.
	pauseFalse := false
	_, resumed, err = s2.UpdateSettings(nil, &pauseFalse)
	if err != nil || !resumed {
		t.Fatalf("UpdateSettings resume: resumed=%v err=%v", resumed, err)
	}
	if ok, err := s2.CommitReport(runRec.ID, runRec.Revision, "late after resume", ""); err != nil || ok {
		t.Fatalf("stale CommitReport after resume = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := s2.CompleteDeviceJob(job.ID, "late file after resume", ""); err != nil || ok {
		t.Fatalf("revoked CompleteDeviceJob after resume = (%v, %v), want (false, nil)", ok, err)
	}

	byID := map[string]GoalView{}
	for _, item := range s2.ListGoals() {
		byID[item.ID] = item
	}
	if byID[gIndPaused.ID].State != coordStatePaused {
		t.Fatalf("individually paused goal changed after global resume: %+v", byID[gIndPaused.ID])
	}
	if byID[gRun.ID].State != coordStateReady || byID[gDev.ID].State != coordStateReady {
		t.Fatalf("revoked goals should be ready after global resume: run=%+v dev=%+v", byID[gRun.ID], byID[gDev.ID])
	}
}

func TestStoreCommitRetryWait(t *testing.T) {
	now := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)
	s, err := openStore(testPrivateDir(t), func() time.Time { return now })
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer s.Close()

	gSched, err := s.CreateGoalWithOptions("check tab", "", 120, GoalOptions{Browser: true})
	if err != nil {
		t.Fatalf("create sched: %v", err)
	}
	gOnce, err := s.CreateGoalWithOptions("check tab once", "", 0, GoalOptions{Once: true, Browser: true})
	if err != nil {
		t.Fatalf("create once: %v", err)
	}

	for i := 0; i < 2; i++ {
		rec, ok, err := s.ClaimDueGoal()
		if err != nil || !ok {
			t.Fatalf("claim %d: ok=%v err=%v", i, ok, err)
		}
		if applied, err := s.CommitRetryWait(rec.ID, rec.Revision, "browser unavailable"); err != nil || !applied {
			t.Fatalf("CommitRetryWait %s: applied=%v err=%v", rec.ID, applied, err)
		}
	}

	byID := map[string]GoalView{}
	for _, item := range s.ListGoals() {
		byID[item.ID] = item
	}
	wantNext := now.Add(120 * time.Second).Format(time.RFC3339)
	if byID[gSched.ID].State != coordStateWaiting || byID[gSched.ID].Next != wantNext || byID[gSched.ID].Error != "browser unavailable" {
		t.Fatalf("scheduled retry wait = %+v, want waiting next=%q", byID[gSched.ID], wantNext)
	}
	if byID[gOnce.ID].State != coordStateFailed || byID[gOnce.ID].Next != "" || byID[gOnce.ID].Error != "browser unavailable" {
		t.Fatalf("once retry wait = %+v, want failed", byID[gOnce.ID])
	}
}

func TestScheduledReportsKeepLastOwnerInstruction(t *testing.T) {
	for _, size := range []int{64, 8000} {
		msgs := []GoalMessage{{Role: "user", Text: "Watch the board"}, {Role: "user", Text: "Only check the design column"}}
		for i := 0; i < 80; i++ {
			msgs = coordBoundMessages(append(msgs, GoalMessage{Role: "assistant", Text: strings.Repeat("x", size)}))
		}
		goal, _, _ := coordGoalPromptContext(GoalRecord{Messages: msgs})
		n := 0
		for _, m := range msgs {
			n += len(m.Text)
		}
		if goal != "Only check the design column" || len(msgs) > 60 || n > 96*1024 || msgs[0].Text != "Watch the board" {
			t.Errorf("report size %d, active instruction %q, retained %d bytes in %d messages", size, goal, n, len(msgs))
		}
	}
}

func TestStoreCommitInferenceRetrySessionBoundsAndGuards(t *testing.T) {
	dir := testPrivateDir(t)
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	s, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}

	g, err := s.CreateGoalWithOptions("Summarize notes", "https://example.org/status", 0, GoalOptions{Once: true, Device: true})
	if err != nil {
		t.Fatalf("CreateGoalWithOptions: %v", err)
	}

	sess := ReviewSession{
		Completed: []Decision{
			{Action: "browse", Text: "https://example.org/status"},
			{Action: "read", Text: "notes.md"},
		},
		Steps:            2,
		InferenceRetries: 1,
		Evidence:         "[source https://example.org/status]\nstatus ok\n\n[device notes.md]\nitem A",
		InitialFetched:   true,
		LocalEvidence:    true,
		PrivateEvidence:  true,
	}

	for attempt := 1; attempt <= coordMaxInferenceRetries; attempt++ {
		rec, ok, err := s.ClaimDueGoal()
		if err != nil || !ok {
			t.Fatalf("ClaimDueGoal attempt %d: ok=%v err=%v", attempt, ok, err)
		}
		if attempt > 1 {
			if rec.Session == nil || rec.Session.Steps != 2 || rec.Session.InferenceRetries != attempt-1 ||
				!rec.Session.InitialFetched || !rec.Session.LocalEvidence || !rec.Session.PrivateEvidence ||
				len(rec.Session.Completed) != 2 || !strings.Contains(rec.Session.Evidence, "item A") {
				t.Fatalf("attempt %d lost session continuity: %+v", attempt, rec.Session)
			}
		}

		sess.InferenceRetries = attempt
		applied, err := s.CommitInferenceRetry(rec.ID, rec.Revision, sess, "outage", 0)
		if err != nil || !applied {
			t.Fatalf("CommitInferenceRetry attempt %d: applied=%v err=%v", attempt, applied, err)
		}
		// Mutating caller slice must not affect persisted session.
		sess.Completed[0].Text = "mutated"

		wantDelay := coordInferenceRetryDelay(attempt)
		wantNext := now.Add(wantDelay)
		views := s.ListGoals()
		if views[0].State != coordStateWaiting || views[0].Next != wantNext.Format(time.RFC3339) {
			t.Fatalf("attempt %d view = %+v, want waiting next=%s", attempt, views[0], wantNext.Format(time.RFC3339))
		}

		// Close and reopen before deadline: retry must not fire early and must keep session.
		if err := s.Close(); err != nil {
			t.Fatalf("Close attempt %d: %v", attempt, err)
		}
		s, err = openStore(dir, clock)
		if err != nil {
			t.Fatalf("reopen attempt %d: %v", attempt, err)
		}
		if err := s.Recover(true); err != nil {
			t.Fatalf("Recover before deadline attempt %d: %v", attempt, err)
		}
		if _, ok, err := s.ClaimDueGoal(); ok || err != nil {
			_ = s.Close()
			t.Fatalf("attempt %d claimed before deadline: ok=%v err=%v", attempt, ok, err)
		}

		now = now.Add(wantDelay)
		// Restore slice entry for next caller iteration.
		sess.Completed[0].Text = "https://example.org/status"
	}

	// Exceeding coordMaxInferenceRetries transitions cleanly to failed and clears session.
	rec, ok, err := s.ClaimDueGoal()
	if err != nil || !ok {
		_ = s.Close()
		t.Fatalf("ClaimDueGoal final attempt: ok=%v err=%v", ok, err)
	}
	sess.InferenceRetries = coordMaxInferenceRetries + 1
	applied, err := s.CommitInferenceRetry(rec.ID, rec.Revision, sess, "exhausted", 0)
	if err != nil || !applied {
		_ = s.Close()
		t.Fatalf("CommitInferenceRetry exhausted: applied=%v err=%v", applied, err)
	}
	v := s.ListGoals()[0]
	if v.State != coordStateFailed || v.Next != "" || v.Error != "exhausted" {
		_ = s.Close()
		t.Fatalf("exhausted retry view = %+v, want failed", v)
	}
	if _, ok, err := s.ClaimDueGoal(); ok || err != nil {
		_ = s.Close()
		t.Fatalf("failed goal should not claim: ok=%v err=%v", ok, err)
	}

	// Stale revision and global pause guards reject CommitInferenceRetry.
	if _, _, err := s.TriggerRun(g.ID); err != nil {
		_ = s.Close()
		t.Fatalf("TriggerRun: %v", err)
	}
	staleRec, ok, err := s.ClaimDueGoal()
	if err != nil || !ok {
		_ = s.Close()
		t.Fatalf("ClaimDueGoal guard test: ok=%v err=%v", ok, err)
	}
	if _, _, err := s.PauseGoal(g.ID); err != nil {
		_ = s.Close()
		t.Fatalf("PauseGoal: %v", err)
	}
	if ok, err := s.CommitInferenceRetry(staleRec.ID, staleRec.Revision, sess, "stale", time.Minute); ok || err != nil {
		_ = s.Close()
		t.Fatalf("paused/stale CommitInferenceRetry = (%v, %v), want (false, nil)", ok, err)
	}
	if _, err := s.ResumeGoal(g.ID); err != nil {
		_ = s.Close()
		t.Fatalf("ResumeGoal: %v", err)
	}
	runRec, ok, err := s.ClaimDueGoal()
	if err != nil || !ok {
		_ = s.Close()
		t.Fatalf("ClaimDueGoal pause-global test: ok=%v err=%v", ok, err)
	}
	pauseTrue := true
	if _, _, err := s.UpdateSettings(nil, &pauseTrue); err != nil {
		_ = s.Close()
		t.Fatalf("UpdateSettings pause: %v", err)
	}
	if ok, err := s.CommitInferenceRetry(runRec.ID, runRec.Revision, sess, "while paused", time.Minute); ok || err != nil {
		_ = s.Close()
		t.Fatalf("globally paused CommitInferenceRetry = (%v, %v), want (false, nil)", ok, err)
	}
	_ = s.Close()
}

func TestStoreDurableLeasesRevisionsBudgetsAndRecovery(t *testing.T) {
	dir := testPrivateDir(t)
	now := time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	s1, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("openStore 1: %v", err)
	}

	g, err := s1.CreateGoalWithOptions("Track budget and leases", "https://example.org/item", 0, GoalOptions{
		Once:           true,
		Device:         true,
		MaxSteps:       5,
		MaxSpecialists: 2,
		Deadline:       now.Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatalf("CreateGoalWithOptions: %v", err)
	}

	rec, ok, err := s1.ClaimDueGoalWithAttempt(3*time.Minute, 30*time.Second)
	if err != nil || !ok || rec.Attempt == nil {
		t.Fatalf("ClaimDueGoalWithAttempt: ok=%v err=%v attempt=%+v", ok, err, rec.Attempt)
	}
	if rec.Attempt.MaxSteps != 5 || rec.Attempt.RemainingBudget != 5 {
		t.Fatalf("attempt budget = %+v, want max=5 remaining=5", rec.Attempt)
	}

	// Checkpoint 2 steps and acquire a durable non-read lease with dispatch key surviving restart.
	if applied, err := s1.CheckpointSession(rec.ID, rec.Revision, ReviewSession{
		Steps:          2,
		Evidence:       "checkpointed-evidence",
		InitialFetched: true,
	}); err != nil || !applied {
		t.Fatalf("CheckpointSession: applied=%v err=%v", applied, err)
	}

	lease1, err := s1.AcquireLease("lease-dispatch-1", "dispatch", rec.ID, "dk-unique-1", "worker-A", rec.Revision, time.Minute, now.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("AcquireLease: %v", err)
	}
	if lease1.DispatchKey != "dk-unique-1" {
		t.Fatalf("DispatchKey = %q, want dk-unique-1", lease1.DispatchKey)
	}

	// Simulate abrupt restart while running (do NOT finish review).
	if err := s1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	// Advance 20s (< 1m lease, < 3m attempt deadline) and reopen.
	now = now.Add(20 * time.Second)
	s2, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("openStore 2: %v", err)
	}
	// Before Recover, unexpired durable lease cannot be acquired by another worker.
	if _, err := s2.AcquireLease("lease-dispatch-1", "dispatch", rec.ID, "dk-unique-1", "worker-B", rec.Revision, time.Minute, now.Add(5*time.Minute)); !errors.Is(err, errLeaseActive) {
		t.Fatalf("unexpired durable lease across restart: got %v, want errLeaseActive", err)
	}

	// A separate standalone durable lease (not bound to the crashed goal revision) stays active across Recover.
	if _, err := s2.AcquireLease("lease-standalone", "session", "", "dk-standalone", "worker-A", 1, time.Minute, now.Add(5*time.Minute)); err != nil {
		t.Fatalf("AcquireLease standalone: %v", err)
	}
	if err := s2.Recover(true); err != nil {
		t.Fatalf("Recover 2: %v", err)
	}
	if _, err := s2.AcquireLease("lease-standalone", "session", "", "dk-standalone", "worker-B", 1, time.Minute, now.Add(5*time.Minute)); !errors.Is(err, errLeaseActive) {
		t.Fatalf("standalone lease after Recover: got %v, want errLeaseActive", err)
	}

	// Crashed running goal had its revision incremented and preserved its 2-step checkpointed budget.
	if minRev := s2.MinRevision(rec.ID); minRev <= rec.Revision {
		t.Fatalf("MinRevision = %d, want > %d", minRev, rec.Revision)
	}
	// Goal-bound lease from old crashed revision was revoked on Recover.
	if _, err := s2.AcquireLease("lease-dispatch-1", "dispatch", rec.ID, "dk-unique-1", "worker-B", rec.Revision, time.Minute, now.Add(5*time.Minute)); !errors.Is(err, errLeaseRevoked) {
		t.Fatalf("revoked goal lease after Recover: got %v, want errLeaseRevoked", err)
	}

	rec2, ok, err := s2.ClaimDueGoalWithAttempt(3*time.Minute, 30*time.Second)
	if err != nil || !ok {
		t.Fatalf("ClaimDueGoalWithAttempt 2: ok=%v err=%v", ok, err)
	}
	if rec2.Session == nil || rec2.Session.Steps != 2 || rec2.Session.Evidence != "checkpointed-evidence" {
		t.Fatalf("lost checkpointed session across crash: %+v", rec2.Session)
	}
	if rec2.Attempt == nil || rec2.Attempt.RemainingBudget != 3 {
		t.Fatalf("attempt remaining budget = %+v, want 3", rec2.Attempt)
	}

	// Specialists share remaining parent budget (3 steps) and enforce MaxSpecialists=2.
	sp1, err := s2.SpawnSpecialist(rec2.ID, rec2.Revision, "spec-1", 2, time.Time{})
	if err != nil {
		t.Fatalf("SpawnSpecialist 1: %v", err)
	}
	sp2, err := s2.SpawnSpecialist(rec2.ID, rec2.Revision, "spec-2", 1, time.Time{})
	if err != nil {
		t.Fatalf("SpawnSpecialist 2: %v", err)
	}
	if _, err := s2.SpawnSpecialist(rec2.ID, rec2.Revision, "spec-3-overbudget", 1, time.Time{}); !errors.Is(err, errBudgetExhausted) {
		t.Fatalf("over-budget specialist: got %v, want errBudgetExhausted", err)
	}
	// Complete sp1 using only 1 of its 2 reserved steps -> 1 step returns to parent budget.
	if ok, err := s2.CompleteSpecialist(rec2.ID, rec2.Revision, sp1.ID, 1, "done-1", ""); err != nil || !ok {
		t.Fatalf("CompleteSpecialist 1: ok=%v err=%v", ok, err)
	}
	if ok, err := s2.CompleteSpecialist(rec2.ID, rec2.Revision, sp2.ID, 1, "done-2", ""); err != nil || !ok {
		t.Fatalf("CompleteSpecialist 2: ok=%v err=%v", ok, err)
	}
	savedRec, _ := s2.GetGoalRecord(rec2.ID)
	if savedRec.Attempt.RemainingBudget != 1 || savedRec.Attempt.UsedSteps != 4 {
		t.Fatalf("shared budget accounting = %+v, want remaining=1 used=4", savedRec.Attempt)
	}

	// Pause persists cancellation floor across restart even after DeleteGoal.
	if _, err := s2.DeleteGoal(g.ID); err != nil {
		t.Fatalf("DeleteGoal: %v", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("Close 2: %v", err)
	}
	s3, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("openStore 3: %v", err)
	}
	defer s3.Close()
	if minRev := s3.MinRevision(g.ID); minRev <= rec2.Revision {
		t.Fatalf("deleted goal cancellation floor lost across restart: minRev=%d want > %d", minRev, rec2.Revision)
	}
}

func TestStoreRecoverExpiresOverdueRunningAttemptAndDeviceJobDeadline(t *testing.T) {
	dir := testPrivateDir(t)
	now := time.Date(2026, 12, 18, 17, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	s1, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	gRun, _ := s1.CreateGoalWithOptions("overdue-running", "", 0, GoalOptions{Once: true})
	gDev, _ := s1.CreateGoalWithOptions("overdue-device", "", 0, GoalOptions{Once: true, Device: true, Deadline: now.Add(2 * time.Minute)})

	recRun, ok, err := s1.ClaimDueGoalWithAttempt(time.Minute, 10*time.Second)
	if err != nil || !ok {
		t.Fatalf("claim 1: %v %v", ok, err)
	}
	recDev, ok, err := s1.ClaimDueGoalWithAttempt(time.Minute, 10*time.Second)
	if err != nil || !ok {
		t.Fatalf("claim 2: %v %v", ok, err)
	}
	if recRun.ID != gRun.ID {
		recRun, recDev = recDev, recRun
	}
	if _, ok, err := s1.CommitWaitingJob(recDev.ID, recDev.Revision, ReviewSession{Steps: 1}, "notes.md"); err != nil || !ok {
		t.Fatalf("CommitWaitingJob: %v %v", ok, err)
	}
	_ = s1.Close()

	// Advance past both the 1m running attempt deadline and 2m device deadline.
	now = now.Add(3 * time.Minute)
	s2, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("openStore 2: %v", err)
	}
	defer s2.Close()
	if err := s2.Recover(true); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	byID := map[string]GoalView{}
	for _, g := range s2.ListGoals() {
		byID[g.ID] = g
	}
	if byID[gRun.ID].State != coordStateFailed || !strings.Contains(byID[gRun.ID].Error, "deadline expired") {
		t.Fatalf("overdue running goal = %+v, want failed with deadline expired", byID[gRun.ID])
	}
	if byID[gDev.ID].State != coordStateFailed || !strings.Contains(byID[gDev.ID].Error, "deadline expired") {
		t.Fatalf("overdue device goal = %+v, want failed with deadline expired", byID[gDev.ID])
	}
}

func TestStoreCommitReportWithSourcesAndScrubAcrossRestart(t *testing.T) {
	dir := testPrivateDir(t)
	now := time.Date(2026, 12, 18, 18, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	s1, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("openStore 1: %v", err)
	}
	g, err := s1.CreateGoalWithOptions("Summarize project status", "", 300, GoalOptions{Workspace: "work"})
	if err != nil {
		t.Fatal(err)
	}
	rec, ok, err := s1.ClaimDueGoal()
	if err != nil || !ok {
		t.Fatalf("ClaimDueGoal: %v %v", ok, err)
	}

	// Validation failure must abort without persisting stale report.
	sv := map[string]uint64{"entry:mem-secret": 1, "src:work:notes": 1}
	applied, err := s1.CommitReportWithSources(rec.ID, rec.Revision, "FORGOTTEN_FACT_ALPHA", "ev", sv, func() error {
		return ErrStaleSource
	})
	if !errors.Is(err, ErrStaleSource) || applied {
		t.Fatalf("stale validate = (%v, %v), want (false, ErrStaleSource)", applied, err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	if strings.Contains(string(raw), "FORGOTTEN_FACT_ALPHA") {
		t.Fatal("aborted stale report leaked into state.json")
	}

	// Successful commit persists report + SourceVersions on disk.
	applied, err = s1.CommitReportWithSources(rec.ID, rec.Revision, "Report citing SECRET_PROJECT_OMEGA", "ev", sv, func() error {
		return nil
	})
	if err != nil || !applied {
		t.Fatalf("CommitReportWithSources: %v %v", applied, err)
	}
	_ = s1.Close()

	// Reopen across restart and scrub forgotten memory source.
	s2, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("openStore 2: %v", err)
	}
	defer s2.Close()
	scrubbed, _, err := s2.ScrubMemorySources(map[string]struct{}{"entry:mem-secret": {}})
	if err != nil || scrubbed != 1 {
		t.Fatalf("ScrubMemorySources = (%d, %v), want (1, nil)", scrubbed, err)
	}
	rawAfter, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawAfter), "SECRET_PROJECT_OMEGA") {
		t.Fatalf("state.json still contains forgotten report after scrub: %s", string(rawAfter))
	}
	got, ok := s2.GetGoalRecord(g.ID)
	if !ok || got.Result != "" || len(got.History) != 0 {
		t.Fatalf("scrubbed goal = %+v, want empty Result and History", got)
	}
	for _, m := range got.Messages {
		if strings.Contains(m.Text, "SECRET_PROJECT_OMEGA") {
			t.Fatalf("scrubbed goal message leaked forgotten text: %+v", m)
		}
	}
}
