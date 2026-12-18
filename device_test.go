package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

const deviceTestToken = "test-device-token-0123456789abcdef"

func deviceTestPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("invalid")})
}

func deviceTestWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func deviceTestNewClient(t *testing.T, serverURL, rootDir string, httpClient *http.Client) *deviceClient {
	t.Helper()
	client, err := newDeviceClient(deviceConfig{
		ServerURL:    serverURL,
		RootDir:      rootDir,
		Token:        deviceTestToken,
		HTTPClient:   httpClient,
		LogWriter:    io.Discard,
		PollTimeout:  500 * time.Millisecond,
		PostTimeout:  500 * time.Millisecond,
		IdleBackoff:  10 * time.Millisecond,
		IdleMax:      40 * time.Millisecond,
		ErrorBackoff: 10 * time.Millisecond,
		ErrorMax:     40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("newDeviceClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestDeviceFilesystemScopingAndList(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	rootDir := filepath.Join(base, "paired")

	deviceTestWriteFile(t, filepath.Join(outside, "escape.txt"), []byte("outside secret"))
	deviceTestWriteFile(t, filepath.Join(outside, "linked.txt"), []byte("hardlinked outside"))
	deviceTestWriteFile(t, filepath.Join(outside, "dir", "inside.txt"), []byte("outside dir"))

	// Allowed files.
	deviceTestWriteFile(t, filepath.Join(rootDir, "notes.md"), []byte("# Notes\nAll clear.\n"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "key-takeaways.md"), []byte("Key takeaways from review."))
	deviceTestWriteFile(t, filepath.Join(rootDir, "environment-setup.md"), []byte("Go 1.27 setup."))
	deviceTestWriteFile(t, filepath.Join(rootDir, "sub", "plan.txt"), []byte("Phase 1 plan."))
	deviceTestWriteFile(t, filepath.Join(rootDir, "UPPER.MD"), []byte("Uppercase ext."))
	deviceTestWriteFile(t, filepath.Join(rootDir, "résumé.txt"), []byte("Unicode filename."))

	// Disallowed extensions.
	deviceTestWriteFile(t, filepath.Join(rootDir, "data.json"), []byte(`{"a":1}`))
	deviceTestWriteFile(t, filepath.Join(rootDir, "run.sh"), []byte("#!/bin/sh\necho hi\n"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "README"), []byte("no extension"))

	// Hidden files and directories.
	deviceTestWriteFile(t, filepath.Join(rootDir, ".hidden.txt"), []byte("hidden file"))
	deviceTestWriteFile(t, filepath.Join(rootDir, ".git", "notes.txt"), []byte("git dir"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "sub", ".dot.md"), []byte("nested hidden"))

	// Secret filenames and directories (rejected by path validation before reading).
	deviceTestWriteFile(t, filepath.Join(rootDir, "secrets.txt"), []byte("top secret"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "password.md"), []byte("hunter2"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "api_key.txt"), []byte("fake"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "token.txt"), []byte("fake"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "pem-leak.txt"), []byte("benign text in secret-named file"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "token-leak.txt"), []byte("benign text in secret-named file"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "env.txt"), []byte("FOO=bar"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "key.txt"), []byte("fake"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "credentials", "prod.txt"), []byte("cred dir"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "private", "diary.md"), []byte("private dir"))

	// Symlinks (both internal and external, files and directories).
	if err := os.Symlink(filepath.Join(outside, "escape.txt"), filepath.Join(rootDir, "ext-sym.txt")); err != nil {
		t.Fatalf("symlink ext-sym.txt: %v", err)
	}
	if err := os.Symlink("notes.md", filepath.Join(rootDir, "int-sym.txt")); err != nil {
		t.Fatalf("symlink int-sym.txt: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "dir"), filepath.Join(rootDir, "ext-dir")); err != nil {
		t.Fatalf("symlink ext-dir: %v", err)
	}
	if err := os.Symlink("sub", filepath.Join(rootDir, "int-dir")); err != nil {
		t.Fatalf("symlink int-dir: %v", err)
	}

	// Hard link from outside into rootDir.
	if err := os.Link(filepath.Join(outside, "linked.txt"), filepath.Join(rootDir, "hardlink.txt")); err != nil {
		t.Fatalf("hardlink: %v", err)
	}

	// Real special file: FIFO named pipe with .txt extension.
	if err := syscall.Mkfifo(filepath.Join(rootDir, "pipe.txt"), 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	// Real special file: Unix domain socket with .txt extension.
	sockPath := filepath.Join(rootDir, "sock.txt")
	sockLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	t.Cleanup(func() { _ = sockLn.Close() })

	// Empty allowed file.
	deviceTestWriteFile(t, filepath.Join(rootDir, "empty.txt"), nil)

	// Directory disguised with .txt extension.
	if err := os.Mkdir(filepath.Join(rootDir, "dir.txt"), 0o700); err != nil {
		t.Fatalf("mkdir dir.txt: %v", err)
	}

	// Binary and invalid UTF-8 files.
	deviceTestWriteFile(t, filepath.Join(rootDir, "binary.txt"), []byte("abc\x00def"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "badutf8.txt"), []byte{0xff, 0xfe, 0xfd})

	// Secret content inside ordinary filenames that pass path validation.
	deviceTestWriteFile(t, filepath.Join(rootDir, "draft-one.txt"), deviceTestPEM())
	deviceTestWriteFile(t, filepath.Join(rootDir, "draft-two.txt"), []byte("active value is "+deviceTestToken+"\n"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "draft-three.txt"), []byte("CONTINUANT_API_KEY=example-api-key\n"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "draft-four.txt"), []byte("AWS_SECRET_ACCESS_KEY=not-a-real-secret-value\n"))

	client := deviceTestNewClient(t, "http://127.0.0.1:18080", rootDir, nil)

	// Verify "." lists ONLY allowed regular non-linked, non-hidden, non-secret .txt/.md files.
	listing, err := client.readScoped(".")
	if err != nil {
		t.Fatalf("list '.': %v", err)
	}
	gotLines := strings.Split(listing, "\n")
	wantPresent := []string{
		"UPPER.MD",
		"empty.txt",
		"environment-setup.md",
		"key-takeaways.md",
		"notes.md",
		"résumé.txt",
		"sub/plan.txt",
	}
	gotSet := make(map[string]bool, len(gotLines))
	for _, line := range gotLines {
		gotSet[line] = true
	}
	for _, want := range wantPresent {
		if !gotSet[want] {
			t.Errorf("listing missing expected file %q; got:\n%s", want, listing)
		}
	}
	wantAbsent := []string{
		"data.json", "run.sh", "README",
		".hidden.txt", ".git/notes.txt", "sub/.dot.md",
		"secrets.txt", "password.md", "api_key.txt", "token.txt", "pem-leak.txt", "token-leak.txt", "env.txt", "key.txt",
		"credentials/prod.txt", "private/diary.md",
		"ext-sym.txt", "int-sym.txt", "ext-dir/inside.txt", "int-dir/plan.txt",
		"hardlink.txt", "pipe.txt", "sock.txt", "dir.txt",
	}
	for _, absent := range wantAbsent {
		if gotSet[absent] {
			t.Errorf("listing unexpectedly included %q; got:\n%s", absent, listing)
		}
	}

	// Verify allowed reads succeed with exact contents.
	allowedReads := map[string]string{
		"empty.txt":            "",
		"notes.md":             "# Notes\nAll clear.\n",
		"key-takeaways.md":     "Key takeaways from review.",
		"environment-setup.md": "Go 1.27 setup.",
		"sub/plan.txt":         "Phase 1 plan.",
		"UPPER.MD":             "Uppercase ext.",
		"résumé.txt":           "Unicode filename.",
	}
	for p, want := range allowedReads {
		got, err := client.readScoped(p)
		if err != nil {
			t.Errorf("readScoped(%q) unexpected error: %v", p, err)
			continue
		}
		if got != want {
			t.Errorf("readScoped(%q) = %q, want %q", p, got, want)
		}
	}

	// Verify all denied paths are rejected without hanging or leaking contents.
	deniedPaths := []string{
		"",
		"/etc/passwd",
		"../outside/escape.txt",
		"sub/../../outside/escape.txt",
		"sub/../notes.md",
		`..\outside\escape.txt`,
		"./notes.md",
		"sub//plan.txt",
		"notes.md/",
		"data.json",
		"run.sh",
		"README",
		".hidden.txt",
		".git/notes.txt",
		"sub/.dot.md",
		"secrets.txt",
		"password.md",
		"api_key.txt",
		"token.txt",
		"env.txt",
		"key.txt",
		"credentials/prod.txt",
		"private/diary.md",
		"ext-sym.txt",
		"int-sym.txt",
		"ext-dir/inside.txt",
		"int-dir/plan.txt",
		"hardlink.txt",
		"pipe.txt",
		"sock.txt",
		"dir.txt",
		"sub",
		"binary.txt",
		"badutf8.txt",
		"pem-leak.txt",
		"token-leak.txt",
		"draft-one.txt",
		"draft-two.txt",
		"draft-three.txt",
		"draft-four.txt",
		"does-not-exist.txt",
	}
	for _, p := range deniedPaths {
		text, err := client.readScoped(p)
		if err == nil {
			t.Errorf("readScoped(%q) unexpectedly succeeded with %q", p, text)
			continue
		}
		if strings.Contains(err.Error(), deviceTestToken) {
			t.Errorf("readScoped(%q) error leaked device token: %v", p, err)
		}
		if strings.Contains(err.Error(), rootDir) {
			t.Errorf("readScoped(%q) error leaked host root path: %v", p, err)
		}
	}
}

func TestDeviceBoundedFilesAndListing(t *testing.T) {
	rootDir := t.TempDir()

	exact := strings.Repeat("a", deviceMaxFileBytes)
	oversizedASCII := strings.Repeat("b", deviceMaxFileBytes+5000)
	// Multi-byte UTF-8: 3-byte euro sign repeated so byte 8192 falls inside a rune.
	oversizedUTF8 := strings.Repeat("€", 3000)

	deviceTestWriteFile(t, filepath.Join(rootDir, "exact.txt"), []byte(exact))
	deviceTestWriteFile(t, filepath.Join(rootDir, "large.txt"), []byte(oversizedASCII))
	deviceTestWriteFile(t, filepath.Join(rootDir, "utf8.md"), []byte(oversizedUTF8))

	client := deviceTestNewClient(t, "http://127.0.0.1:18080", rootDir, nil)

	gotExact, err := client.readScoped("exact.txt")
	if err != nil {
		t.Fatalf("read exact.txt: %v", err)
	}
	if len(gotExact) != deviceMaxFileBytes || gotExact != exact {
		t.Fatalf("exact.txt len=%d, want %d", len(gotExact), deviceMaxFileBytes)
	}

	gotLarge, err := client.readScoped("large.txt")
	if err != nil {
		t.Fatalf("read large.txt: %v", err)
	}
	if len(gotLarge) != deviceMaxFileBytes {
		t.Fatalf("large.txt len=%d, want %d", len(gotLarge), deviceMaxFileBytes)
	}

	gotUTF8, err := client.readScoped("utf8.md")
	if err != nil {
		t.Fatalf("read utf8.md: %v", err)
	}
	if len(gotUTF8) > deviceMaxFileBytes || len(gotUTF8) == 0 {
		t.Fatalf("utf8.md len=%d, want (0, %d]", len(gotUTF8), deviceMaxFileBytes)
	}
	if !utf8.ValidString(gotUTF8) {
		t.Fatalf("utf8.md truncated output is not valid UTF-8")
	}

	// Verify "." listing is bounded to <= 8192 bytes without partial filenames.
	manyDir := t.TempDir()
	for i := 0; i < 400; i++ {
		name := fmt.Sprintf("long-directory-entry-filename-number-%04d.txt", i)
		deviceTestWriteFile(t, filepath.Join(manyDir, name), []byte("ok"))
	}
	manyClient := deviceTestNewClient(t, "http://127.0.0.1:18080", manyDir, nil)
	listing, err := manyClient.readScoped(".")
	if err != nil {
		t.Fatalf("list manyDir: %v", err)
	}
	if len(listing) > deviceMaxFileBytes {
		t.Fatalf("listing len=%d exceeds %d", len(listing), deviceMaxFileBytes)
	}
	for _, line := range strings.Split(listing, "\n") {
		if !strings.HasSuffix(line, ".txt") {
			t.Fatalf("listing truncated mid-filename: %q", line)
		}
	}
}

func TestDeviceRejectsSymlinkRootAndBadConfig(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	symRoot := filepath.Join(base, "symroot")
	if err := os.Symlink(realDir, symRoot); err != nil {
		t.Fatalf("symlink root: %v", err)
	}
	filePath := filepath.Join(base, "notadir.txt")
	deviceTestWriteFile(t, filePath, []byte("hello"))

	if _, err := newDeviceClient(deviceConfig{
		ServerURL: "http://127.0.0.1:8080",
		RootDir:   symRoot,
		Token:     deviceTestToken,
	}); err == nil {
		t.Fatal("expected symlink root directory to be rejected")
	}
	for _, alias := range []string{symRoot + "/", symRoot + "/.", symRoot + "/./"} {
		if _, err := deviceOpenSafeRoot(alias); err == nil {
			t.Fatalf("expected symlink root alias %q to be rejected", alias)
		}
	}

	symFSRoot := filepath.Join(base, "fsroot")
	if err := os.Symlink(string(filepath.Separator), symFSRoot); err != nil {
		t.Fatalf("symlink fs root: %v", err)
	}
	for _, rootAlias := range []string{
		"/",
		"//",
		"/.",
		"/tmp/..",
		symFSRoot,
		symFSRoot + "/",
		symFSRoot + "/.",
	} {
		if d, err := deviceOpenSafeRoot(rootAlias); err == nil {
			_ = d.Close()
			t.Fatalf("expected filesystem root alias %q to be rejected", rootAlias)
		}
	}

	// Positive control: a real directory with trailing slash or "/." is accepted.
	for _, validRoot := range []string{realDir, realDir + "/", realDir + "/."} {
		d, err := deviceOpenSafeRoot(validRoot)
		if err != nil {
			t.Fatalf("expected real directory %q to be accepted, got: %v", validRoot, err)
		}
		_ = d.Close()
	}

	if _, err := newDeviceClient(deviceConfig{
		ServerURL: "http://127.0.0.1:8080",
		RootDir:   filePath,
		Token:     deviceTestToken,
	}); err == nil {
		t.Fatal("expected non-directory root to be rejected")
	}

	// Validate server URL security rules.
	badURLs := []string{
		"",
		"http://example.com",
		"http://192.0.2.10:8080",
		"ftp://127.0.0.1:8080",
		"https://user:pass@example.com",
		"https://example.com?",
		"https://example.com?token=abc",
		"https://example.com#frag",
		"https://",
	}
	for _, raw := range badURLs {
		if _, err := deviceValidateServerURL(raw); err == nil {
			t.Errorf("deviceValidateServerURL(%q) unexpectedly succeeded", raw)
		}
	}

	goodURLs := map[string]string{
		"https://agent.example.com/":     "https://agent.example.com",
		"https://agent.example.com/sub/": "https://agent.example.com/sub",
		"http://127.0.0.1:8080":          "http://127.0.0.1:8080",
		"http://localhost:8080/":         "http://localhost:8080",
		"http://[::1]:8080":              "http://[::1]:8080",
	}
	for raw, want := range goodURLs {
		got, err := deviceValidateServerURL(raw)
		if err != nil {
			t.Errorf("deviceValidateServerURL(%q) unexpected error: %v", raw, err)
			continue
		}
		if got != want {
			t.Errorf("deviceValidateServerURL(%q) = %q, want %q", raw, got, want)
		}
	}

	// Token validation.
	for _, tok := range []string{"", "too-short", strings.Repeat("a", 23), deviceTestToken + "\n", "has space " + deviceTestToken} {
		if err := deviceValidateToken(tok); err == nil {
			t.Errorf("deviceValidateToken(%q) unexpectedly succeeded", tok)
		}
	}
}

func TestDeviceNoRedirectsAndNoTokenLeaks(t *testing.T) {
	var trapHits atomic.Int32
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trapHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer trap.Close()

	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, trap.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	rootDir := t.TempDir()
	deviceTestWriteFile(t, filepath.Join(rootDir, "note.txt"), []byte("hello"))

	client := deviceTestNewClient(t, redirector.URL, rootDir, redirector.Client())

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if _, _, err := client.pollJob(ctx); !errors.Is(err, errDeviceRedirectBlocked) {
		t.Fatalf("pollJob expected errDeviceRedirectBlocked, got %v", err)
	}
	if _, err := client.postResult(ctx, deviceResult{ID: "job-1", Text: "ok"}); !errors.Is(err, errDeviceRedirectBlocked) {
		t.Fatalf("postResult expected errDeviceRedirectBlocked, got %v", err)
	}
	if hits := trapHits.Load(); hits != 0 {
		t.Fatalf("redirect target was contacted %d times; want 0", hits)
	}
}

func TestDevicePollExecuteStale409AndGracefulStop(t *testing.T) {
	rootDir := t.TempDir()
	deviceTestWriteFile(t, filepath.Join(rootDir, "notes.md"), []byte("meeting at 10am"))
	deviceTestWriteFile(t, filepath.Join(rootDir, "secrets.txt"), []byte("do not send"))

	var mu sync.Mutex
	pollStep := 0
	var results []deviceResult
	var rawBodies []map[string]any
	done := make(chan struct{})
	var closeOnce sync.Once

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+deviceTestToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/device/job":
			mu.Lock()
			step := pollStep
			pollStep++
			mu.Unlock()

			switch step {
			case 0:
				// Idle 204.
				w.WriteHeader(http.StatusNoContent)
			case 1:
				// Transient 500 to exercise error backoff.
				w.WriteHeader(http.StatusInternalServerError)
			case 2:
				// List job.
				_ = json.NewEncoder(w).Encode(deviceJob{ID: "job-list", Path: "."})
			case 3:
				// Read allowed file (server will respond 409 stale on POST).
				_ = json.NewEncoder(w).Encode(deviceJob{ID: "job-stale", Path: "notes.md"})
			case 4:
				// Read denied secret file.
				_ = json.NewEncoder(w).Encode(deviceJob{ID: "job-denied", Path: "secrets.txt"})
			case 5:
				// Read allowed file cleanly after 409.
				_ = json.NewEncoder(w).Encode(deviceJob{ID: "job-ok", Path: "notes.md"})
			default:
				w.WriteHeader(http.StatusNoContent)
			}

		case r.Method == http.MethodPost && r.URL.Path == "/api/device/result":
			var raw map[string]any
			if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			b, _ := json.Marshal(raw)
			var res deviceResult
			_ = json.Unmarshal(b, &res)

			mu.Lock()
			rawBodies = append(rawBodies, raw)
			results = append(results, res)
			count := len(results)
			mu.Unlock()

			if res.ID == "job-stale" {
				w.WriteHeader(http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusOK)
			if count >= 4 {
				closeOnce.Do(func() { close(done) })
			}

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := deviceTestNewClient(t, srv.URL, rootDir, srv.Client())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- client.Run(ctx)
	}()

	select {
	case <-done:
		cancel()
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for device client to finish jobs")
	}

	if err := <-errCh; err != nil {
		t.Fatalf("Run returned error on graceful stop: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	if len(results) != 4 {
		t.Fatalf("got %d results, want 4: %+v", len(results), results)
	}

	// Verify exact lowercase JSON keys on every result payload.
	for i, raw := range rawBodies {
		if len(raw) != 3 {
			t.Errorf("result[%d] keys=%v, want exactly id/text/error", i, raw)
		}
		for _, k := range []string{"id", "text", "error"} {
			if _, ok := raw[k]; !ok {
				t.Errorf("result[%d] missing lowercase key %q", i, k)
			}
		}
	}

	if results[0].ID != "job-list" || results[0].Text != "notes.md" || results[0].Error != "" {
		t.Errorf("unexpected list result: %+v", results[0])
	}
	if results[1].ID != "job-stale" || results[1].Text != "meeting at 10am" || results[1].Error != "" {
		t.Errorf("unexpected stale result: %+v", results[1])
	}
	if results[2].ID != "job-denied" || results[2].Text != "" || results[2].Error == "" {
		t.Errorf("unexpected denied result: %+v", results[2])
	}
	if results[3].ID != "job-ok" || results[3].Text != "meeting at 10am" || results[3].Error != "" {
		t.Errorf("unexpected ok result: %+v", results[3])
	}
}

func TestDevicePollDeadlineRecoversFromStalledServer(t *testing.T) {
	rootDir := t.TempDir()
	deviceTestWriteFile(t, filepath.Join(rootDir, "ok.txt"), []byte("recovered"))

	var attempts atomic.Int32
	gotResult := make(chan deviceResult, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/device/job":
			if attempts.Add(1) == 1 {
				// Stall past poll timeout, exiting once client cancels request.
				<-r.Context().Done()
				return
			}
			_ = json.NewEncoder(w).Encode(deviceJob{ID: "job-recover", Path: "ok.txt"})
		case "/api/device/result":
			var res deviceResult
			_ = json.NewDecoder(r.Body).Decode(&res)
			w.WriteHeader(http.StatusOK)
			select {
			case gotResult <- res:
			default:
			}
		}
	}))
	defer srv.Close()

	client, err := newDeviceClient(deviceConfig{
		ServerURL:    srv.URL,
		RootDir:      rootDir,
		Token:        deviceTestToken,
		PollTimeout:  60 * time.Millisecond,
		PostTimeout:  200 * time.Millisecond,
		IdleBackoff:  10 * time.Millisecond,
		IdleMax:      30 * time.Millisecond,
		ErrorBackoff: 10 * time.Millisecond,
		ErrorMax:     30 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("newDeviceClient: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- client.Run(ctx) }()

	select {
	case res := <-gotResult:
		cancel()
		if res.ID != "job-recover" || res.Text != "recovered" || res.Error != "" {
			t.Fatalf("unexpected recovered result: %+v", res)
		}
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("timed out waiting for recovery after stalled poll")
	}

	if err := <-errCh; err != nil {
		t.Fatalf("Run error: %v", err)
	}
}

func TestRunDeviceCLIAndUnauthorizedError(t *testing.T) {
	rootDir := t.TempDir()

	// Missing token.
	t.Setenv(deviceTokenEnvVar, "")
	if err := runDevice([]string{"-server", "http://127.0.0.1:8080", "-root", rootDir}); err == nil {
		t.Fatal("expected error when CONTINUANT_DEVICE_TOKEN is missing")
	}

	// Valid token, bad args.
	t.Setenv(deviceTokenEnvVar, deviceTestToken)
	if err := runDevice([]string{"-server", "http://127.0.0.1:8080", "-root", rootDir, "extra"}); err == nil {
		t.Fatal("expected error for unexpected positional argument")
	}
	if err := runDevice([]string{"-unknown-flag"}); err == nil {
		t.Fatal("expected error for unknown flag")
	}

	// Revoked / unauthorized device stops cleanly and never leaks token in error.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	err := runDevice([]string{"-server", srv.URL, "-root", rootDir})
	if !errors.Is(err, errDeviceUnauthorized) {
		t.Fatalf("expected errDeviceUnauthorized, got %v", err)
	}
	if strings.Contains(err.Error(), deviceTestToken) {
		t.Fatalf("unauthorized error leaked token: %v", err)
	}
}

func TestDeviceSecretContentScreeningAndBoundary(t *testing.T) {
	rootDir := t.TempDir()
	client := deviceTestNewClient(t, "http://127.0.0.1:18080", rootDir, nil)

	// Confirm secret filenames fail path validation specifically for filename reason.
	for _, secretName := range []string{"pem-leak.txt", "token-leak.txt"} {
		_, err := deviceValidateRelPath(secretName)
		if err == nil || err.Error() != "secret files are not allowed" {
			t.Fatalf("deviceValidateRelPath(%q) = %v, want %q", secretName, err, "secret files are not allowed")
		}
	}

	// Ordinary filenames must pass path validation so refusal proves content screening.
	ordinaryCases := []struct {
		name   string
		secret string
	}{
		{name: "meeting-notes.txt", secret: deviceTestToken},
		{name: "journal-entry.md", secret: string(deviceTestPEM())},
		{name: "setup-notes.txt", secret: "CONTINUANT_API_KEY=example-value"},
		{name: "access-notes.md", secret: "CONTINUANT_BROWSER_TOKEN=example-browser-value"},
		{name: "deploy-notes.txt", secret: "export CONTINUANT_TOKEN=example-owner-value"},
		{name: "infra-notes.md", secret: "AWS_SECRET_ACCESS_KEY=not-a-real-secret-value"},
	}

	offsets := []int{0, 8180, 8190}
	for _, tc := range ordinaryCases {
		if _, err := deviceValidateRelPath(tc.name); err != nil {
			t.Fatalf("ordinary fixture %q unexpectedly failed path validation: %v", tc.name, err)
		}
		for _, offset := range offsets {
			content := []byte(strings.Repeat("a", offset) + "\n" + tc.secret + "\n")
			deviceTestWriteFile(t, filepath.Join(rootDir, tc.name), content)

			text, err := client.readScoped(tc.name)
			if err == nil {
				t.Errorf("%s at offset %d unexpectedly succeeded (%d bytes)", tc.name, offset, len(text))
				continue
			}
			if err.Error() != "secret content is not allowed" {
				t.Errorf("%s at offset %d error = %q, want %q", tc.name, offset, err.Error(), "secret content is not allowed")
			}
			if strings.Contains(err.Error(), deviceTestToken) || strings.Contains(err.Error(), rootDir) {
				t.Errorf("%s error leaked sensitive info: %v", tc.name, err)
			}
		}
	}

	// Long active device token split across boundary must also be screened via dynamic lookahead.
	longToken := "long-device-token-" + strings.Repeat("x", deviceSecretLookaheadBytes+128)
	longClient, err := newDeviceClient(deviceConfig{
		ServerURL: "http://127.0.0.1:18080",
		RootDir:   rootDir,
		Token:     longToken,
		LogWriter: io.Discard,
	})
	if err != nil {
		t.Fatalf("newDeviceClient longToken: %v", err)
	}
	t.Cleanup(func() { _ = longClient.Close() })
	deviceTestWriteFile(t, filepath.Join(rootDir, "long-boundary.txt"), []byte(strings.Repeat("a", 8190)+longToken))
	if text, err := longClient.readScoped("long-boundary.txt"); err == nil {
		t.Fatalf("long active token at boundary unexpectedly allowed (%d bytes)", len(text))
	} else if err.Error() != "secret content is not allowed" {
		t.Fatalf("long active token error = %q, want %q", err.Error(), "secret content is not allowed")
	}

	// Positive controls: ordinary files without secrets (including >8192 bytes and prose mentioning env names) succeed.
	cleanLong := strings.Repeat("a", 8180) + "\nSet CONTINUANT_API_KEY in your environment before starting.\n" + strings.Repeat("b", 200)
	deviceTestWriteFile(t, filepath.Join(rootDir, "meeting-notes.txt"), []byte(cleanLong))
	got, err := client.readScoped("meeting-notes.txt")
	if err != nil {
		t.Fatalf("clean control meeting-notes.txt failed: %v", err)
	}
	if len(got) != deviceMaxFileBytes || !utf8.ValidString(got) {
		t.Fatalf("clean control len=%d valid=%v, want %d valid UTF-8", len(got), utf8.ValidString(got), deviceMaxFileBytes)
	}

	// Control: invalid UTF-8 byte at byte 8191 is not silently dropped by truncation.
	badAtEdge := append(bytes.Repeat([]byte("a"), deviceMaxFileBytes-1), 0xff, 'b', 'c')
	deviceTestWriteFile(t, filepath.Join(rootDir, "edge-utf8.txt"), badAtEdge)
	if _, err := client.readScoped("edge-utf8.txt"); err == nil || err.Error() != "non-utf8 files are not allowed" {
		t.Fatalf("edge-utf8.txt error = %v, want %q", err, "non-utf8 files are not allowed")
	}
}

func TestDeviceBoundedReadDirEnumeration(t *testing.T) {
	dir := t.TempDir()
	const total = deviceDirReadBatch*2 + 75
	for i := 0; i < total; i++ {
		name := fmt.Sprintf("entry-%04d.txt", i)
		deviceTestWriteFile(t, filepath.Join(dir, name), []byte("ok"))
	}

	f, err := os.Open(dir)
	if err != nil {
		t.Fatalf("open dir: %v", err)
	}
	defer f.Close()

	const limit = deviceDirReadBatch + 50
	entries, err := deviceReadDirBounded(f, limit)
	if err != nil {
		t.Fatalf("deviceReadDirBounded: %v", err)
	}
	if len(entries) != limit {
		t.Fatalf("deviceReadDirBounded returned %d entries, want %d", len(entries), limit)
	}

	// Ensure full walk also respects global deviceMaxWalkEntries and deviceMaxFileBytes bounds.
	client := deviceTestNewClient(t, "http://127.0.0.1:18080", dir, nil)
	listing, err := client.readScoped(".")
	if err != nil {
		t.Fatalf("list dir: %v", err)
	}
	if len(listing) > deviceMaxFileBytes || len(listing) == 0 {
		t.Fatalf("listing len=%d, want (0, %d]", len(listing), deviceMaxFileBytes)
	}
}

func TestDeviceFatalRedirectAndPermanentRejectionDoNotLoop(t *testing.T) {
	cases := []struct {
		name     string
		handler  func(calls *atomic.Int32) http.HandlerFunc
		wantErr  error
		maxCalls int32
	}{
		{
			name: "poll redirect with location",
			handler: func(calls *atomic.Int32) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					http.Redirect(w, r, "https://example.invalid/steal", http.StatusTemporaryRedirect)
				}
			},
			wantErr:  errDeviceRedirectBlocked,
			maxCalls: 1,
		},
		{
			name: "poll bare 307 without location",
			handler: func(calls *atomic.Int32) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					w.WriteHeader(http.StatusTemporaryRedirect)
				}
			},
			wantErr:  errDeviceRedirectBlocked,
			maxCalls: 1,
		},
		{
			name: "poll permanent 404",
			handler: func(calls *atomic.Int32) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantErr:  errDeviceRequestRejected,
			maxCalls: 1,
		},
		{
			name: "result redirect",
			handler: func(calls *atomic.Int32) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/api/device/job" {
						_ = json.NewEncoder(w).Encode(deviceJob{ID: "job-redir", Path: "ok.txt"})
						return
					}
					calls.Add(1)
					http.Redirect(w, r, "https://example.invalid/steal", http.StatusPermanentRedirect)
				}
			},
			wantErr:  errDeviceRedirectBlocked,
			maxCalls: 1,
		},
		{
			name: "result permanent 413",
			handler: func(calls *atomic.Int32) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/api/device/job" {
						_ = json.NewEncoder(w).Encode(deviceJob{ID: "job-413", Path: "ok.txt"})
						return
					}
					calls.Add(1)
					w.WriteHeader(http.StatusRequestEntityTooLarge)
				}
			},
			wantErr:  errDeviceRequestRejected,
			maxCalls: 1,
		},
		{
			name: "result permanent 400",
			handler: func(calls *atomic.Int32) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/api/device/job" {
						_ = json.NewEncoder(w).Encode(deviceJob{ID: "job-400", Path: "ok.txt"})
						return
					}
					calls.Add(1)
					w.WriteHeader(http.StatusBadRequest)
				}
			},
			wantErr:  errDeviceRequestRejected,
			maxCalls: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			deviceTestWriteFile(t, filepath.Join(rootDir, "ok.txt"), []byte("hello"))

			var calls atomic.Int32
			srv := httptest.NewServer(tc.handler(&calls))
			defer srv.Close()

			client := deviceTestNewClient(t, srv.URL, rootDir, srv.Client())
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			err := client.Run(ctx)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Run() error = %v, want %v", err, tc.wantErr)
			}
			if got := calls.Load(); got != tc.maxCalls {
				t.Fatalf("endpoint called %d times, want %d (must not loop or retry)", got, tc.maxCalls)
			}
			if strings.Contains(err.Error(), deviceTestToken) || strings.Contains(err.Error(), rootDir) {
				t.Fatalf("error leaked sensitive data: %v", err)
			}
		})
	}
}

func TestDeviceSanitizedRetryDiagnosticsAndCLIHelp(t *testing.T) {
	rootDir := t.TempDir()
	deviceTestWriteFile(t, filepath.Join(rootDir, "ok.txt"), []byte("recovered"))

	var pollCalls atomic.Int32
	var postCalls atomic.Int32
	done := make(chan struct{})
	var closeOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/device/job":
			n := pollCalls.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if n == 2 {
				_ = json.NewEncoder(w).Encode(deviceJob{ID: "job-retry", Path: "ok.txt"})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "/api/device/result":
			if postCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.WriteHeader(http.StatusOK)
			closeOnce.Do(func() { close(done) })
		}
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	client, err := newDeviceClient(deviceConfig{
		ServerURL:    srv.URL,
		RootDir:      rootDir,
		Token:        deviceTestToken,
		LogWriter:    &logBuf,
		PollTimeout:  300 * time.Millisecond,
		PostTimeout:  300 * time.Millisecond,
		IdleBackoff:  10 * time.Millisecond,
		IdleMax:      30 * time.Millisecond,
		ErrorBackoff: 10 * time.Millisecond,
		ErrorMax:     30 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("newDeviceClient: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- client.Run(ctx) }()

	select {
	case <-done:
		cancel()
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("timed out waiting for retry recovery")
	}

	if err := <-errCh; err != nil {
		t.Fatalf("Run error: %v", err)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "HTTP 503") || !strings.Contains(logs, "HTTP 429") {
		t.Fatalf("expected retry diagnostics for 503 and 429, got:\n%s", logs)
	}
	if strings.Contains(logs, deviceTestToken) {
		t.Fatalf("retry diagnostics leaked device token:\n%s", logs)
	}
	if strings.Contains(logs, rootDir) {
		t.Fatalf("retry diagnostics leaked host root path:\n%s", logs)
	}

	// Verify sanitizer strips control chars, redacts secrets, and bounds length.
	dirty := "err\r\n\x1b[31m token=" + deviceTestToken + " root=" + rootDir + " " + strings.Repeat("z", 400)
	sanitized := deviceSanitizeDiagnostic(dirty, deviceTestToken, rootDir)
	if strings.Contains(sanitized, deviceTestToken) || strings.Contains(sanitized, rootDir) {
		t.Fatalf("sanitizer failed to redact sensitive values: %q", sanitized)
	}
	if strings.ContainsAny(sanitized, "\r\n\x1b") {
		t.Fatalf("sanitizer left control characters: %q", sanitized)
	}
	if len(sanitized) > deviceMaxDiagnosticBytes || !utf8.ValidString(sanitized) {
		t.Fatalf("sanitizer length=%d valid=%v", len(sanitized), utf8.ValidString(sanitized))
	}

	// Verify CLI help prints useful usage and exits cleanly without requiring token.
	t.Setenv(deviceTokenEnvVar, "")
	var helpBuf bytes.Buffer
	if err := runDeviceWithIO([]string{"-h"}, &helpBuf); err != nil {
		t.Fatalf("runDeviceWithIO(-h) returned unexpected error: %v", err)
	}
	helpOut := helpBuf.String()
	for _, want := range []string{"continuant device", "-server", "-root", deviceTokenEnvVar} {
		if !strings.Contains(helpOut, want) {
			t.Errorf("CLI help missing %q; got:\n%s", want, helpOut)
		}
	}

	// Verify invalid flag prints usage and returns an error.
	var badFlagBuf bytes.Buffer
	if err := runDeviceWithIO([]string{"-no-such-flag"}, &badFlagBuf); err == nil {
		t.Fatal("expected error for invalid flag")
	}
	if !strings.Contains(badFlagBuf.String(), "usage: continuant device") {
		t.Errorf("expected usage on invalid flag, got:\n%s", badFlagBuf.String())
	}
}

func TestDeviceDesktopRelayFailClosedDisconnectAndReplacement(t *testing.T) {
	now := time.Date(2026, 12, 18, 11, 30, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := NewOwnerControlHub(clock)
	driver := newTestClientDesktopDriver("laptop-relay-1", "Owner Laptop")

	var pollCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+deviceTestToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/device/desktop/poll" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch pollCalls.Add(1) {
		case 1:
			_ = json.NewEncoder(w).Encode(DeviceDesktopBatch{
				SessionID:    "sess-1",
				ConnectionID: "desk:laptop",
				AccountID:    "acct-owner",
				TargetID:     "laptop-relay-1",
				Generation:   1,
				Events: []DesktopInputEvent{
					{Kind: DesktopInputMouseDown, X: 10, Y: 10, Button: "left"},
					{Kind: DesktopInputMouseMove, X: 20, Y: 10},
					{Kind: DesktopInputMouseMove, X: 30, Y: 10},
				},
			})
		case 2:
			// Server reports stale/revoked session via 409 Conflict.
			w.WriteHeader(http.StatusConflict)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	relay, err := NewDeviceDesktopRelay(DeviceDesktopRelayConfig{
		ServerURL:    srv.URL,
		Token:        deviceTestToken,
		ConnectionID: "desk:laptop",
		AccountID:    "acct-owner",
		TargetID:     "laptop-relay-1",
		Generation:   1,
		Driver:       driver,
		ControlGate:  hub,
		HTTPClient:   srv.Client(),
		Now:          clock,
	})
	if err != nil {
		t.Fatalf("NewDeviceDesktopRelay: %v", err)
	}
	defer relay.Close()

	// Fail closed before owner controls authorized and before Enable().
	if err := relay.Enable(); !errors.Is(err, ErrOwnerControlsUnauthorized) {
		t.Fatalf("Enable before owner auth = %v, want ErrOwnerControlsUnauthorized", err)
	}
	if _, err := relay.PollAndExecuteOnce(context.Background()); !errors.Is(err, ErrOwnerControlsUnauthorized) {
		t.Fatalf("Poll before Enable = %v, want ErrOwnerControlsUnauthorized", err)
	}

	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-relay",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "laptop-relay-1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := relay.Enable(); err != nil {
		t.Fatalf("Enable after owner auth: %v", err)
	}

	// Poll 1: delivers 3 events cleanly; mouse button is now held!
	sent, err := relay.PollAndExecuteOnce(context.Background())
	if err != nil || sent != 3 {
		t.Fatalf("Poll 1 = (%d, %v), want (3, nil)", sent, err)
	}
	heldBtns, _, _ := driver.HeldState()
	if heldBtns != 1 {
		t.Fatalf("expected 1 held mouse button before disconnect/revoke, got %d", heldBtns)
	}

	// Poll 2: server returns 409 -> immediately halts AND releases held mouse button!
	if _, err := relay.PollAndExecuteOnce(context.Background()); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("Poll 2 on 409 = %v, want ErrSessionRevoked", err)
	}
	heldBtns, _, releases := driver.HeldState()
	if heldBtns != 0 || releases == 0 {
		t.Fatalf("expected held button released on 409, got held=%d releases=%d", heldBtns, releases)
	}

	// Re-enable and verify mismatched generation (account replacement) executes ZERO events!
	if err := relay.Enable(); err != nil {
		t.Fatal(err)
	}
	sent, err = relay.ExecuteBatch(context.Background(), DeviceDesktopBatch{
		SessionID:    "sess-2",
		ConnectionID: "desk:laptop",
		AccountID:    "acct-owner",
		TargetID:     "laptop-relay-1",
		Generation:   2, // generation drift!
		Events: []DesktopInputEvent{
			{Kind: DesktopInputMouseClick, X: 5, Y: 5, Button: "left"},
		},
	})
	if !errors.Is(err, ErrTargetReplaced) || sent != 0 {
		t.Fatalf("stale generation batch = (%d, %v), want (0, ErrTargetReplaced)", sent, err)
	}

	// Re-enable and verify mid-batch disconnect stops mouse input immediately!
	if err := relay.Enable(); err != nil {
		t.Fatal(err)
	}
	var hookCount int
	driver.sendHook = func(_ context.Context, _ DesktopInputEvent) error {
		hookCount++
		if hookCount == 2 {
			driver.SetConnected(false)
			relay.Disconnect("network dropped mid-drag")
		}
		return nil
	}
	sent, err = relay.ExecuteBatch(context.Background(), DeviceDesktopBatch{
		SessionID:    "sess-3",
		ConnectionID: "desk:laptop",
		AccountID:    "acct-owner",
		TargetID:     "laptop-relay-1",
		Generation:   1,
		Events: []DesktopInputEvent{
			{Kind: DesktopInputMouseDown, X: 1, Y: 1, Button: "left"},
			{Kind: DesktopInputMouseMove, X: 2, Y: 1},
			{Kind: DesktopInputMouseMove, X: 3, Y: 1},
			{Kind: DesktopInputMouseMove, X: 4, Y: 1},
		},
	})
	if !errors.Is(err, ErrDesktopDisconnected) || sent != 1 {
		t.Fatalf("mid-batch disconnect = (%d, %v), want (1, ErrDesktopDisconnected)", sent, err)
	}
	heldBtns, _, _ = driver.HeldState()
	if heldBtns != 0 {
		t.Fatalf("held buttons after mid-batch disconnect = %d, want 0", heldBtns)
	}
}

func TestDeviceAmbientReporterLocalMinimizationAndRevocation(t *testing.T) {
	now := time.Date(2026, 12, 18, 11, 45, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-dev-amb",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
	}); err != nil {
		t.Fatal(err)
	}

	collector := NewAmbientCollector(AmbientConfig{
		DeviceID:    "laptop-1",
		ControlGate: hub,
		Now:         clock,
	})
	defer collector.Close()

	receiver := NewAmbientBatchReceiver(hub)
	if err := receiver.SetEnabled(true); err != nil {
		t.Fatal(err)
	}

	var receivedBodies []string
	var bodyMu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+deviceTestToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		bodyMu.Lock()
		receivedBodies = append(receivedBodies, string(raw))
		bodyMu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(raw))
		receiver.Handler().ServeHTTP(w, r)
	}))
	defer srv.Close()

	reporter, err := NewDeviceAmbientReporter(DeviceAmbientReporterConfig{
		ServerURL:  srv.URL,
		Token:      deviceTestToken,
		Collector:  collector,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewDeviceAmbientReporter: %v", err)
	}

	// Disabled by default: zero events accepted or posted.
	if err := reporter.Observe(AmbientRawEvent{Source: AmbientSourceApp, AppName: "terminal"}); !errors.Is(err, ErrAmbientDisabled) {
		t.Fatalf("observe while disabled = %v, want ErrAmbientDisabled", err)
	}

	if err := collector.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := collector.SetSourceOptIn(AmbientSourceProject, true); err != nil {
		t.Fatal(err)
	}
	if err := collector.SetSourceOptIn(AmbientSourceDocumentChanges, true); err != nil {
		t.Fatal(err)
	}

	// Sensitive browser title & health events are rejected locally BEFORE reaching the server!
	_ = reporter.Observe(AmbientRawEvent{Source: AmbientSourceActiveWindow, AppName: "Chrome", BrowserTitle: "Secret Bank Tab"})
	_ = reporter.Observe(AmbientRawEvent{Source: AmbientSourceProject, ProjectPath: "/home/owner/code/continuant"})
	_ = reporter.Observe(AmbientRawEvent{
		Source:       AmbientSourceDocumentChanges,
		ProjectPath:  "/home/owner/code/continuant",
		DocumentPath: "/home/owner/code/continuant/notes.md",
		DocumentBody: "RAW_LOCAL_BODY_NEVER_TRANSMITTED",
	})

	posted, err := reporter.FlushAndPost(context.Background())
	if err != nil || posted != 2 {
		t.Fatalf("FlushAndPost = (%d, %v), want (2, nil)", posted, err)
	}

	bodyMu.Lock()
	wirePayload := strings.Join(receivedBodies, "\n")
	bodyMu.Unlock()
	for _, forbidden := range []string{"Secret Bank Tab", "/home/owner/code", "RAW_LOCAL_BODY", deviceTestToken} {
		if strings.Contains(wirePayload, forbidden) {
			t.Fatalf("device ambient upload leaked forbidden data %q:\n%s", forbidden, wirePayload)
		}
	}
	if len(receiver.Batches()) != 1 || len(receiver.Batches()[0].Buckets) != 2 {
		t.Fatalf("unexpected receiver batches: %+v", receiver.Batches())
	}

	// Server disables ambient receiver -> next post returns 409 + X-Continuant-Ambient-Revoke: all,
	// automatically disabling the local device collector!
	if err := receiver.SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	if err := reporter.Observe(AmbientRawEvent{Source: AmbientSourceProject, ProjectPath: "/home/owner/code/continuant"}); err != nil {
		t.Fatal(err)
	}
	if _, err := reporter.FlushAndPost(context.Background()); !errors.Is(err, ErrAmbientDisabled) {
		t.Fatalf("FlushAndPost when server disabled = %v, want ErrAmbientDisabled", err)
	}
	enabled, _, _ := collector.Status()
	if enabled {
		t.Fatal("device ambient collector must auto-disable after server revoke/409")
	}
}

// Regression for P1 #13: concurrent AmbientBatchReceiver.Batches() readers and RevokeSource()
// writers MUST NOT race on shared Buckets backing arrays or bucket maps/slices.
func TestAmbientBatchReceiverConcurrentBatchesAndRevokeSourceRace(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	hub := NewOwnerControlHub(func() time.Time { return now })
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-recv-race",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
	}); err != nil {
		t.Fatal(err)
	}

	receiver := NewAmbientBatchReceiver(hub)
	if err := receiver.SetEnabled(true); err != nil {
		t.Fatal(err)
	}

	postBatch := func() {
		payload, err := json.Marshal(AmbientBatch{
			DeviceID:    "laptop-race",
			GeneratedAt: now,
			Buckets: []AmbientAggregateBucket{
				{
					WindowStart:   now,
					WindowEnd:     now.Add(15 * time.Minute),
					Source:        AmbientSourceApp,
					SourceVersion: 1,
					App:           "editor",
					EventCount:    3,
				},
				{
					WindowStart:    now,
					WindowEnd:      now.Add(15 * time.Minute),
					Source:         AmbientSourceDocumentChanges,
					SourceVersion:  1,
					Project:        "continuant",
					FileExtensions: map[string]int{".go": 2, ".md": 1},
					EventCount:     3,
				},
				{
					WindowStart:   now,
					WindowEnd:     now.Add(15 * time.Minute),
					Source:        AmbientSourceProject,
					SourceVersion: 1,
					Project:       "continuant",
					EventCount:    1,
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/device/ambient", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		receiver.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("POST /api/device/ambient = %d %s", w.Code, w.Body.String())
		}
	}

	postBatch()
	// Snapshot before revoke must remain immutable even after RevokeSource runs!
	before := receiver.Batches()
	if len(before) != 1 || len(before[0].Buckets) != 3 {
		t.Fatalf("expected 1 batch with 3 buckets before revoke, got %+v", before)
	}
	receiver.RevokeSource(AmbientSourceDocumentChanges)
	if len(before[0].Buckets) != 3 || before[0].Buckets[1].Source != AmbientSourceDocumentChanges {
		t.Fatalf("RevokeSource mutated previously returned Batches() snapshot: %+v", before[0].Buckets)
	}
	receiver.AllowSource(AmbientSourceDocumentChanges)

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				batches := receiver.Batches()
				for _, batch := range batches {
					for _, b := range batch.Buckets {
						_ = b.Source
						_ = b.EventCount
						for ext, cnt := range b.FileExtensions {
							_ = ext
							_ = cnt
						}
						for _, cls := range b.SensitiveClasses {
							_ = cls
						}
					}
				}
			}
		}()
	}
	for g := 0; g < 2; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				if id%2 == 0 {
					receiver.RevokeSource(AmbientSourceDocumentChanges)
					receiver.AllowSource(AmbientSourceDocumentChanges)
				} else {
					postBatch()
				}
			}
		}(g)
	}
	wg.Wait()
}
