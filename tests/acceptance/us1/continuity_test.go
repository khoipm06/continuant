package us1_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	sc1OwnerToken  = "sc1-owner-token-1234567890abcdef"
	sc1DeviceToken = "sc1-device-token-1234567890abcdef"
)

type sc1GoalView struct {
	ID      string `json:"id"`
	Goal    string `json:"goal"`
	State   string `json:"state"`
	Pending string `json:"pending"`
	Result  string `json:"result"`
	History []struct {
		Text string `json:"text"`
	} `json:"history"`
}

func buildContinuantBinary(t *testing.T) string {
	t.Helper()
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	bin := filepath.Join(t.TempDir(), "continuant")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build continuant: %v\n%s", err, out)
	}
	return bin
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startContinuantServe(t *testing.T, bin, dataDir, modelBaseURL string) (baseURL string, stop func()) {
	t.Helper()
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatalf("chmod data dir: %v", err)
	}
	addr := freeLoopbackAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "serve", "-listen", addr, "-data", dataDir)
	cmd.Env = append(os.Environ(),
		"CONTINUANT_TOKEN="+sc1OwnerToken,
		"CONTINUANT_DEVICE_TOKEN="+sc1DeviceToken,
		"CONTINUANT_BASE_URL="+modelBaseURL,
		"CONTINUANT_MODEL=sc1-mock-model",
		"CONTINUANT_API_KEY=",
		"CONTINUANT_BROWSER_TOKEN=",
	)
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start continuant serve: %v", err)
	}

	baseURL = "http://" + addr
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/settings", nil)
		req.Header.Set("Authorization", "Bearer "+sc1OwnerToken)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return baseURL, func() {
					cancel()
					_ = cmd.Wait()
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	_ = cmd.Wait()
	t.Fatalf("continuant serve did not become ready at %s\nlogs:\n%s", baseURL, logs.String())
	return "", nil
}

func sc1Request(t *testing.T, method, url, token string, body any) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func waitGoalCondition(t *testing.T, baseURL, goalID string, pred func(sc1GoalView) bool) sc1GoalView {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last sc1GoalView
	for time.Now().Before(deadline) {
		code, data := sc1Request(t, http.MethodGet, baseURL+"/api/goals", sc1OwnerToken, nil)
		if code == http.StatusOK {
			var list []sc1GoalView
			if err := json.Unmarshal(data, &list); err == nil {
				for _, g := range list {
					if g.ID == goalID {
						last = g
						if pred(g) {
							return g
						}
					}
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for goal %s; last=%+v", goalID, last)
	return last
}

func TestSC1ContinuityRestartPauseAndDeviceRevocation(t *testing.T) {
	var serverOnlyCalls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		prompt := ""
		if len(req.Messages) > 0 {
			prompt = req.Messages[len(req.Messages)-1].Content
		}
		var reply string
		switch {
		case strings.Contains(prompt, "server-only-review"):
			n := serverOnlyCalls.Add(1)
			reply = fmt.Sprintf("Server-only completed #%d", n)
		case strings.Contains(prompt, "LAPTOP_EVIDENCE_OK"):
			reply = `{"action":"report","text":"Completed with laptop evidence: LAPTOP_EVIDENCE_OK"}`
		case strings.Contains(prompt, "laptop-review") || strings.Contains(prompt, "pause-invalidates-review"):
			reply = `{"action":"read","text":"notes.md"}`
		default:
			reply = `{"action":"wait"}`
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": reply}}},
		})
	}))
	defer provider.Close()

	bin := buildContinuantBinary(t)
	dataDir := t.TempDir()

	// 1. Start coordinator with laptop disconnected.
	base1, stop1 := startContinuantServe(t, bin, dataDir, provider.URL+"/v1")

	code, body := sc1Request(t, http.MethodPost, base1+"/api/goals", sc1OwnerToken, map[string]any{
		"goal": "server-only-review", "once": true,
	})
	if code != http.StatusCreated {
		stop1()
		t.Fatalf("create server-only goal = %d %s", code, body)
	}
	var gServer sc1GoalView
	_ = json.Unmarshal(body, &gServer)

	code, body = sc1Request(t, http.MethodPost, base1+"/api/goals", sc1OwnerToken, map[string]any{
		"goal": "laptop-review", "once": true, "device": true,
	})
	if code != http.StatusCreated {
		stop1()
		t.Fatalf("create laptop goal = %d %s", code, body)
	}
	var gLaptop sc1GoalView
	_ = json.Unmarshal(body, &gLaptop)

	// Server-only completes once while laptop goal waits visibly.
	doneServer := waitGoalCondition(t, base1, gServer.ID, func(g sc1GoalView) bool { return g.State == "completed" })
	if len(doneServer.History) != 1 || serverOnlyCalls.Load() != 1 {
		stop1()
		t.Fatalf("server-only history=%d calls=%d, want 1", len(doneServer.History), serverOnlyCalls.Load())
	}
	waitGoalCondition(t, base1, gLaptop.ID, func(g sc1GoalView) bool { return g.State == "waiting" && g.Pending == "notes.md" })

	// 2. Restart coordinator mid-review with laptop still disconnected.
	stop1()
	base2, stop2 := startContinuantServe(t, bin, dataDir, provider.URL+"/v1")
	defer stop2()

	time.Sleep(100 * time.Millisecond)
	if serverOnlyCalls.Load() != 1 {
		t.Fatalf("server-only ran again after restart: calls=%d", serverOnlyCalls.Load())
	}
	waitGoalCondition(t, base2, gLaptop.ID, func(g sc1GoalView) bool { return g.State == "waiting" && g.Pending == "notes.md" })

	// 3. Reconnect laptop -> single completion!
	code, jobBody := sc1Request(t, http.MethodGet, base2+"/api/device/job", sc1DeviceToken, nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/device/job = %d %s", code, jobBody)
	}
	var job struct {
		ID   string `json:"id"`
		Path string `json:"path"`
	}
	_ = json.Unmarshal(jobBody, &job)
	if job.Path != "notes.md" {
		t.Fatalf("device job = %+v", job)
	}
	if code, resBody := sc1Request(t, http.MethodPost, base2+"/api/device/result", sc1DeviceToken, map[string]any{
		"id": job.ID, "text": "LAPTOP_EVIDENCE_OK",
	}); code != http.StatusOK {
		t.Fatalf("POST /api/device/result = %d %s", code, resBody)
	}
	doneLaptop := waitGoalCondition(t, base2, gLaptop.ID, func(g sc1GoalView) bool {
		return g.State == "completed" && strings.Contains(g.Result, "LAPTOP_EVIDENCE_OK")
	})
	if len(doneLaptop.History) != 1 {
		t.Fatalf("laptop history len = %d, want 1", len(doneLaptop.History))
	}

	// 4. Repeat with pause before reconnect -> old queued job and late results rejected with 409!
	code, body = sc1Request(t, http.MethodPost, base2+"/api/goals", sc1OwnerToken, map[string]any{
		"goal": "pause-invalidates-review", "once": true, "device": true,
	})
	if code != http.StatusCreated {
		t.Fatalf("create paused goal = %d %s", code, body)
	}
	var gPause sc1GoalView
	_ = json.Unmarshal(body, &gPause)
	waitGoalCondition(t, base2, gPause.ID, func(g sc1GoalView) bool { return g.State == "waiting" && g.Pending == "notes.md" })

	code, jobBody2 := sc1Request(t, http.MethodGet, base2+"/api/device/job", sc1DeviceToken, nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/device/job 2 = %d", code)
	}
	var job2 struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(jobBody2, &job2)

	// Emergency Stop All pauses dispatch and invalidates queued jobs.
	if code, body := sc1Request(t, http.MethodPost, base2+"/api/activity/stop-all", sc1OwnerToken, map[string]string{"reason": "sc1-pause"}); code != http.StatusOK {
		t.Fatalf("stop-all = %d %s", code, body)
	}
	// Late device result after pause MUST be rejected (409).
	if code, _ := sc1Request(t, http.MethodPost, base2+"/api/device/result", sc1DeviceToken, map[string]any{
		"id": job2.ID, "text": "STALE_LATE_RESULT",
	}); code != http.StatusConflict {
		t.Fatalf("late device result after pause = %d, want 409", code)
	}

	// 5. Revoke device and verify revocation persists across restart!
	if code, body := sc1Request(t, http.MethodPost, base2+"/api/connections/device/revoke", sc1OwnerToken, nil); code != http.StatusOK {
		t.Fatalf("revoke device = %d %s", code, body)
	}
	stop2()
	base3, stop3 := startContinuantServe(t, bin, dataDir, provider.URL+"/v1")
	defer stop3()

	if code, _ := sc1Request(t, http.MethodGet, base3+"/api/device/job", sc1DeviceToken, nil); code != http.StatusUnauthorized {
		t.Fatalf("revoked device after restart = %d, want 401", code)
	}
}
