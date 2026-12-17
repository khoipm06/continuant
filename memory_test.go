package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func memoryRequestTest(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestMemoryHandlerScopeSearchCorrectionForgetAndRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "memory")
	h, err := newMemoryHandler(dir)
	if err != nil {
		t.Fatal(err)
	}
	created := memoryRequestTest(t, h, "POST", "/api/memory", `{"workspace":"alpha","text":"Submit report by Friday","source":"thread-1","source_version":"v1","due":"2026-12-25T10:00:00Z"}`)
	if created.Code != 201 {
		t.Fatalf("create: %d %s", created.Code, created.Body)
	}
	var item memoryEntry
	if err := json.Unmarshal(created.Body.Bytes(), &item); err != nil {
		t.Fatal(err)
	}
	if item.ID == "" || item.Revision != 1 || item.SourceVersion != "v1" || item.Due == nil {
		t.Fatalf("unexpected item: %+v", item)
	}
	if got := memoryRequestTest(t, h, "GET", "/api/memory?workspace=beta&q=report", ""); got.Code != 200 || got.Body.String() != "[]\n" {
		t.Fatalf("workspace isolation: %d %s", got.Code, got.Body)
	}
	if got := memoryRequestTest(t, h, "GET", "/api/memory?workspace=alpha&q=report", ""); got.Code != 200 || !strings.Contains(got.Body.String(), item.ID) {
		t.Fatalf("search: %d %s", got.Code, got.Body)
	}
	updated := memoryRequestTest(t, h, "POST", "/api/memory/"+item.ID+"/update", `{"revision":1,"text":"Submit report by Monday","source_version":"v2","due":"2026-12-28T10:00:00Z"}`)
	if updated.Code != 200 {
		t.Fatalf("update: %d %s", updated.Code, updated.Body)
	}
	if got := memoryRequestTest(t, h, "POST", "/api/memory/"+item.ID+"/update", `{"revision":1,"text":"stale"}`); got.Code != 409 {
		t.Fatalf("stale update: %d %s", got.Code, got.Body)
	}
	h, err = newMemoryHandler(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := memoryRequestTest(t, h, "GET", "/api/memory?workspace=alpha&q=Friday", ""); got.Code != 200 || got.Body.String() != "[]\n" {
		t.Fatalf("old text after correction: %d %s", got.Code, got.Body)
	}
	if got := memoryRequestTest(t, h, "POST", "/api/memory/"+item.ID+"/delete", `{"revision":2}`); got.Code != 200 {
		t.Fatalf("delete: %d %s", got.Code, got.Body)
	}
	if got := memoryRequestTest(t, h, "GET", "/api/memory?workspace=alpha&q=Monday", ""); got.Code != 200 || got.Body.String() != "[]\n" {
		t.Fatalf("forgotten item visible: %d %s", got.Code, got.Body)
	}
}

func TestMemoryHandlerConcurrentCreate(t *testing.T) {
	h, err := newMemoryHandler(filepath.Join(t.TempDir(), "memory"))
	if err != nil {
		t.Fatal(err)
	}
	const n = 12
	var wg sync.WaitGroup
	wg.Add(n)
	errs := make(chan string, n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			w := memoryRequestTest(t, h, "POST", "/api/memory", `{"workspace":"alpha","text":"daily review","source":"owner"}`)
			if w.Code != 201 {
				errs <- w.Body.String()
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	got := memoryRequestTest(t, h, "GET", "/api/memory?workspace=alpha", "")
	var items []memoryEntry
	if err := json.Unmarshal(got.Body.Bytes(), &items); err != nil {
		t.Fatal(err)
	}
	if len(items) != n {
		t.Fatalf("got %d entries, want %d", len(items), n)
	}
	if fi, err := os.Stat(filepath.Join(filepath.Dir(h.(*memoryHandler).path), "memory.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("memory file permissions: %v %v", fi, err)
	}
}
