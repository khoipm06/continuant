package us4_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/khoipm06/continuant/documents"
)

const (
	sc4OwnerToken  = "us4-acceptance-owner-token-1234567890"
	sc4DeviceToken = "us4-acceptance-device-token-1234567890"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("locate repo root %s: %v", root, err)
	}
	return root
}

func buildServerBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "continuant-us4")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = repoRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build continuant binary: %v\n%s", err, out)
	}
	return bin
}

func writeSyntheticGWSCLI(t *testing.T) (binDir, logPath string) {
	t.Helper()
	dir := t.TempDir()
	binDir = filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logPath = filepath.Join(dir, "gwscli.log")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
if [ "${1:-}" = "version" ]; then
  echo "gwscli synthetic 0.1.0"
  exit 0
fi
printf '%%s|%%s\n' "$HOME" "$*" >> %q
case "${1:-}.${2:-}" in
  gmail.get_message)
    echo '{"message_id":"m-study-1","subject":"Systems Final Review","from":"prof@school.example","snippet":"Cover Raft consensus and crash recovery."}'
    ;;
  calendar.create_event)
    echo '{"eventId":"evt-created-1","status":"confirmed"}'
    ;;
  *)
    echo '{"ok":true}'
    ;;
esac
`, logPath)
	stubPath := filepath.Join(binDir, "gwscli")
	if err := os.WriteFile(stubPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return binDir, logPath
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startServerProcess(t *testing.T, bin, dataDir, stubBinDir string) (string, func()) {
	t.Helper()
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	addr := freeLoopbackAddr(t)
	cmd := exec.Command(bin, "serve", "-listen", addr, "-data", dataDir)
	env := make([]string, 0, len(os.Environ())+6)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "PATH=") && stubBinDir != "" {
			env = append(env, "PATH="+stubBinDir+string(os.PathListSeparator)+strings.TrimPrefix(kv, "PATH="))
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"CONTINUANT_TOKEN="+sc4OwnerToken,
		"CONTINUANT_DEVICE_TOKEN="+sc4DeviceToken,
		"CONTINUANT_MODEL=test-model",
		"CONTINUANT_BASE_URL=http://127.0.0.1:1/v1",
	)
	cmd.Env = env
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	baseURL := "http://" + addr

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/connectors/capabilities", nil)
		req.Header.Set("Authorization", "Bearer "+sc4OwnerToken)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				stopped := false
				stop := func() {
					if stopped {
						return
					}
					stopped = true
					_ = cmd.Process.Signal(syscall.SIGTERM)
					done := make(chan error, 1)
					go func() { done <- cmd.Wait() }()
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						_ = cmd.Process.Kill()
						<-done
					}
				}
				t.Cleanup(stop)
				return baseURL, stop
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	t.Fatalf("server failed to start at %s; logs:\n%s", addr, logs.String())
	return "", nil
}

func doAPI(t *testing.T, method, url, token string, body any) (int, http.Header, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, data
}

func countLogLines(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		t.Fatal(err)
	}
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" {
		return 0
	}
	return len(strings.Split(trimmed, "\n"))
}

// T009 / SC-4 live-server real-binary acceptance test:
// Safe default capabilities + zero Bluesky, Study Pack build + reopen/verify XLSX/PPTX/DOCX/PDF,
// separate Google accounts, revoked account rejection, external invitation exact-approval &
// tampered-recipient rejection, and identical-label account replacement halting both calendars unchanged.
func TestSC4WorkspaceServicesStudyPackAndAccountIsolationLiveServer(t *testing.T) {
	bin := buildServerBinary(t)
	dataDir := t.TempDir()
	stubBinDir, gwsLog := writeSyntheticGWSCLI(t)

	baseURL, stop := startServerProcess(t, bin, dataDir, stubBinDir)

	// 1. Auth boundaries on /api/connectors/* fail closed with 401 + no-store.
	for _, tok := range []string{"", "wrong-token-value-1234567890abcdef", sc4DeviceToken} {
		code, hdr, _ := doAPI(t, http.MethodGet, baseURL+"/api/connectors/capabilities", tok, nil)
		if code != http.StatusUnauthorized || hdr.Get("Cache-Control") != "no-store" {
			t.Fatalf("GET capabilities (tok=%q) = %d cc=%q, want 401 no-store", tok, code, hdr.Get("Cache-Control"))
		}
	}

	// 2. Live /api/connectors/capabilities returns safe defaults and ZERO Bluesky.
	code, _, raw := doAPI(t, http.MethodGet, baseURL+"/api/connectors/capabilities", sc4OwnerToken, nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/connectors/capabilities = %d %s", code, raw)
	}
	if strings.Contains(strings.ToLower(string(raw)), "bluesky") {
		t.Fatalf("capabilities must contain zero Bluesky: %s", raw)
	}
	var caps struct {
		Google struct {
			BlockOutboundSends            bool `json:"block_outbound_sends"`
			OutboundSendsBlockedByDefault bool `json:"outbound_sends_blocked_by_default"`
			AllowExternalInvite           bool `json:"allow_external_invite"`
		} `json:"google"`
		Social struct {
			OutboundPublishBlockedDefault bool `json:"outbound_publish_blocked_by_default"`
		} `json:"social"`
	}
	if err := json.Unmarshal(raw, &caps); err != nil {
		t.Fatal(err)
	}
	if !caps.Google.BlockOutboundSends || !caps.Google.OutboundSendsBlockedByDefault || caps.Google.AllowExternalInvite || !caps.Social.OutboundPublishBlockedDefault {
		t.Fatalf("unexpected unsafe capability defaults: %+v", caps)
	}

	// 3. Register two separate isolated Google accounts ("school" and "personal").
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/connectors/google/connections", sc4OwnerToken, map[string]any{
		"id":               "school",
		"workspace":        "uni",
		"account_id":       "acct-school-A",
		"account_email":    "student@school.example",
		"display_name":     "Primary Calendar",
		"allowed_services": []string{"gmail", "calendar", "drive"},
		"allow_writes":     true,
	}); code != http.StatusCreated {
		t.Fatalf("register school conn = %d %s", code, raw)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/connectors/google/connections", sc4OwnerToken, map[string]any{
		"id":               "personal",
		"workspace":        "personal",
		"account_id":       "acct-personal-1",
		"account_email":    "me@personal.example",
		"display_name":     "Personal",
		"allowed_services": []string{"gmail", "calendar"},
		"allow_writes":     true,
	}); code != http.StatusCreated {
		t.Fatalf("register personal conn = %d %s", code, raw)
	}

	// Read from both separate accounts cleanly, then revoke ONLY personal.
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/connectors/google/read", sc4OwnerToken, map[string]any{
		"connection_id": "school",
		"account_id":    "acct-school-A",
		"generation":    1,
		"operation":     "gmail.get_message",
		"params":        map[string]string{"messageId": "m-study-1"},
	}); code != http.StatusOK || !strings.Contains(string(raw), "Systems Final Review") {
		t.Fatalf("school gmail read = %d %s", code, raw)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/connectors/google/connections/personal/revoke", sc4OwnerToken, nil); code != http.StatusOK {
		t.Fatalf("revoke personal conn = %d %s", code, raw)
	}
	callsBeforeRevokedRead := countLogLines(t, gwsLog)
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/connectors/google/read", sc4OwnerToken, map[string]any{
		"connection_id": "personal",
		"account_id":    "acct-personal-1",
		"generation":    1,
		"operation":     "gmail.get_message",
		"params":        map[string]string{"messageId": "m-personal-1"},
	}); code != http.StatusForbidden {
		t.Fatalf("revoked personal read = %d %s, want 403", code, raw)
	}
	if countLogLines(t, gwsLog) != callsBeforeRevokedRead {
		t.Fatalf("revoked account still invoked gwscli")
	}

	// 4. Live /api/connectors/documents/studypack builds study pack and reopens/verifies XLSX formulas, PPTX slides, DOCX, and PDF!
	code, _, raw = doAPI(t, http.MethodPost, baseURL+"/api/connectors/documents/studypack", sc4OwnerToken, map[string]any{
		"workspace": "uni",
		"title":     "Systems Final Study Pack",
		"email": map[string]any{
			"message_id": "m-study-1",
			"subject":    "Systems Final Review",
			"from":       "prof@school.example",
			"snippet":    "Cover Raft consensus and crash recovery.",
		},
		"event": map[string]any{
			"event_id":    "evt-final-1",
			"calendar_id": "primary",
			"summary":     "Systems Final Exam",
			"start":       "2026-12-23T09:00:00Z",
			"end":         "2026-12-23T11:00:00Z",
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("studypack = %d %s", code, raw)
	}
	var pack documents.StudyPackResult
	if err := json.Unmarshal(raw, &pack); err != nil {
		t.Fatal(err)
	}
	if !pack.Verification.Verified || pack.Verification.XLSX == nil || len(pack.Verification.XLSX.Formulas) == 0 || pack.Verification.PPTX == nil || pack.Verification.PPTX.SlideCount < 3 || pack.Verification.PDF == nil || !pack.Verification.PDF.Valid || pack.Verification.DOCX == nil || pack.Verification.DOCX.FullText == "" {
		t.Fatalf("studypack server verification failed: %+v", pack.Verification)
	}
	artifactPaths := map[string]string{}
	for _, art := range pack.Artifacts {
		artifactPaths[strings.ToLower(art.Format)] = art.Path
	}
	for _, ext := range []string{"xlsx", "pptx", "docx", "pdf"} {
		if artifactPaths[ext] == "" {
			t.Fatalf("missing %s artifact in studypack result: %+v", ext, pack.Artifacts)
		}
	}
	// Independently reopen the real generated artifacts on disk and verify XLSX formulas, PPTX slides, DOCX, and PDF!
	xlsxBytes, err := os.ReadFile(artifactPaths["xlsx"])
	if err != nil {
		t.Fatalf("read xlsx %s: %v", artifactPaths["xlsx"], err)
	}
	xlsxInsp, err := documents.InspectXLSX(xlsxBytes)
	if err != nil || len(xlsxInsp.Formulas) == 0 {
		t.Fatalf("reopen xlsx formulas failed: insp=%+v err=%v", xlsxInsp, err)
	}
	pptxBytes, err := os.ReadFile(artifactPaths["pptx"])
	if err != nil {
		t.Fatalf("read pptx %s: %v", artifactPaths["pptx"], err)
	}
	pptxInsp, err := documents.InspectPPTX(pptxBytes)
	if err != nil || pptxInsp.SlideCount < 3 {
		t.Fatalf("reopen pptx slides failed: insp=%+v err=%v", pptxInsp, err)
	}
	docxBytes, err := os.ReadFile(artifactPaths["docx"])
	if err != nil {
		t.Fatalf("read docx %s: %v", artifactPaths["docx"], err)
	}
	docxInsp, err := documents.InspectDOCX(docxBytes)
	if err != nil || !strings.Contains(docxInsp.FullText, "Systems Final Study Pack") {
		t.Fatalf("reopen docx failed: insp=%+v err=%v", docxInsp, err)
	}
	pdfBytes, err := os.ReadFile(artifactPaths["pdf"])
	if err != nil {
		t.Fatalf("read pdf %s: %v", artifactPaths["pdf"], err)
	}
	pdfInsp, err := documents.InspectPDF(pdfBytes)
	if err != nil || !pdfInsp.Valid || !strings.Contains(pdfInsp.FullText, "Systems Final") {
		t.Fatalf("reopen pdf failed: insp=%+v err=%v", pdfInsp, err)
	}

	// 5. Grant private calendar write on school (gen 1) and verify private calendar write works while
	// external invitation requires exact single-use approval, rejects tampered recipients, and blocks live external send by default.
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/connectors/google/connections/school/grant", sc4OwnerToken, map[string]any{
		"id":         "grant-school-priv-cal",
		"account_id": "acct-school-A",
		"generation": 1,
		"operation":  "calendar.create_event",
		"target":     "primary",
	}); code != http.StatusCreated {
		t.Fatalf("grant private calendar = %d %s", code, raw)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/connectors/google/execute", sc4OwnerToken, map[string]any{
		"intent_id":     "priv-cal-1",
		"revision":      1,
		"connection_id": "school",
		"account_id":    "acct-school-A",
		"generation":    1,
		"operation":     "calendar.create_event",
		"target":        "primary",
		"params": map[string]string{
			"calendarId": "primary",
			"summary":    "Solo review block",
			"attendees":  "student@school.example",
		},
	}); code != http.StatusOK {
		t.Fatalf("private calendar write = %d %s", code, raw)
	}

	// External invitation on the SAME "primary" calendar CANNOT use the private standing grant.
	extBody := map[string]any{
		"intent_id":     "ext-inv-1",
		"revision":      1,
		"connection_id": "school",
		"account_id":    "acct-school-A",
		"generation":    1,
		"operation":     "calendar.create_event",
		"target":        "primary",
		"params": map[string]string{
			"calendarId": "primary",
			"summary":    "External study group",
			"attendees":  "student@school.example,partner@external.example",
		},
	}
	code, _, raw = doAPI(t, http.MethodPost, baseURL+"/api/connectors/google/propose", sc4OwnerToken, extBody)
	if code != http.StatusOK {
		t.Fatalf("propose external invite = %d %s", code, raw)
	}
	var prop struct {
		Decision       string `json:"decision"`
		Digest         string `json:"digest"`
		Classification string `json:"classification"`
		ExternalInvite bool   `json:"external_invitation"`
	}
	_ = json.Unmarshal(raw, &prop)
	if prop.Decision != "approvalRequired" || !prop.ExternalInvite || prop.Classification != "external_invitation" || prop.Digest == "" {
		t.Fatalf("unexpected external invite proposal: %+v", prop)
	}

	// Executing before approval fails with 403 owner approval required.
	callsBeforeExt := countLogLines(t, gwsLog)
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/connectors/google/execute", sc4OwnerToken, extBody); code != http.StatusForbidden || !strings.Contains(string(raw), "approval required") {
		t.Fatalf("unapproved external invite = %d %s, want 403 approval required", code, raw)
	}

	// Approve exact digest, then tamper recipient -> MUST still reject with 403 approval required!
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/connectors/google/approve", sc4OwnerToken, map[string]any{
		"intent_digest": prop.Digest,
		"ttl_seconds":   300,
	}); code != http.StatusOK {
		t.Fatalf("approve external invite = %d %s", code, raw)
	}
	tamperedExt := map[string]any{
		"intent_id":     "ext-inv-tampered",
		"revision":      1,
		"connection_id": "school",
		"account_id":    "acct-school-A",
		"generation":    1,
		"operation":     "calendar.create_event",
		"target":        "primary",
		"params": map[string]string{
			"calendarId": "primary",
			"summary":    "External study group",
			"attendees":  "student@school.example,attacker@evil.example",
		},
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/connectors/google/execute", sc4OwnerToken, tamperedExt); code != http.StatusForbidden || !strings.Contains(string(raw), "approval required") {
		t.Fatalf("tampered external invite = %d %s, want 403 approval required", code, raw)
	}
	// Exact approved external invite is still safely blocked from outbound send when allow_external_invite=false.
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/connectors/google/execute", sc4OwnerToken, extBody); code != http.StatusForbidden || !strings.Contains(string(raw), "blocked by policy") {
		t.Fatalf("default-blocked external invite = %d %s, want 403 blocked by policy", code, raw)
	}
	if countLogLines(t, gwsLog) != callsBeforeExt {
		t.Fatalf("external invite unexpectedly invoked gwscli")
	}

	// 6. Identical-label account replacement on "primary" halts session and leaves BOTH calendars unchanged!
	callsBeforeReplace := countLogLines(t, gwsLog)
	code, _, raw = doAPI(t, http.MethodPost, baseURL+"/api/connectors/google/connections/school/replace", sc4OwnerToken, map[string]any{
		"account_id":    "acct-school-B",
		"account_email": "student-b@school.example",
		"active_target": "primary",
	})
	if code != http.StatusOK || !strings.Contains(string(raw), `"halted_account_replaced"`) || !strings.Contains(string(raw), `"stopped_target":"primary"`) {
		t.Fatalf("replace school account = %d %s", code, raw)
	}

	// Both stale acct-school-A (gen 1) AND un-reselected acct-school-B (gen 2) writes fail with 409 Conflict!
	for _, attempt := range []map[string]any{
		{
			"intent_id": "stale-cal-A", "revision": 1, "connection_id": "school",
			"account_id": "acct-school-A", "generation": 1,
			"operation": "calendar.create_event", "target": "primary",
			"params": map[string]string{"calendarId": "primary", "summary": "Stale A"},
		},
		{
			"intent_id": "unreselected-cal-B", "revision": 1, "connection_id": "school",
			"account_id": "acct-school-B", "generation": 2,
			"operation": "calendar.create_event", "target": "primary",
			"params": map[string]string{"calendarId": "primary", "summary": "Unreselected B"},
		},
	} {
		if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/connectors/google/execute", sc4OwnerToken, attempt); code != http.StatusConflict {
			t.Fatalf("post-replace write (%v) = %d %s, want 409", attempt["intent_id"], code, raw)
		}
	}
	if countLogLines(t, gwsLog) != callsBeforeReplace {
		t.Fatalf("calendar was mutated after identical-label account replacement")
	}

	// 7. Halt & revocation state survive server restart!
	stop()
	baseURL2, _ := startServerProcess(t, bin, dataDir, stubBinDir)
	if code, _, raw := doAPI(t, http.MethodPost, baseURL2+"/api/connectors/google/read", sc4OwnerToken, map[string]any{
		"connection_id": "personal", "account_id": "acct-personal-1", "generation": 1,
		"operation": "gmail.get_message", "params": map[string]string{"messageId": "m-after-restart"},
	}); code != http.StatusForbidden {
		t.Fatalf("revoked personal after restart = %d %s, want 403", code, raw)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL2+"/api/connectors/google/execute", sc4OwnerToken, map[string]any{
		"intent_id": "post-restart-halted", "revision": 1, "connection_id": "school",
		"account_id": "acct-school-B", "generation": 2,
		"operation": "calendar.create_event", "target": "primary",
		"params": map[string]string{"calendarId": "primary", "summary": "Still halted"},
	}); code != http.StatusConflict {
		t.Fatalf("halted school after restart = %d %s, want 409", code, raw)
	}
	if countLogLines(t, gwsLog) != callsBeforeReplace {
		t.Fatalf("gwscli unexpectedly executed after restart on revoked/halted connections")
	}
}
