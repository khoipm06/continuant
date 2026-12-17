package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const memoryFileLimit = 16 << 20
const memoryMaxBody = 32 * 1024

type memoryEntry struct {
	ID            string     `json:"id"`
	Workspace     string     `json:"workspace"`
	Text          string     `json:"text"`
	Source        string     `json:"source"`
	SourceVersion string     `json:"source_version,omitempty"`
	Due           *time.Time `json:"due,omitempty"`
	Revision      int64      `json:"revision"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	DeletedAt     *time.Time `json:"deleted_at,omitempty"`
}

type memoryDisk struct {
	Entries []memoryEntry `json:"entries"`
}
type memoryHandler struct {
	mu      sync.Mutex
	path    string
	entries map[string]memoryEntry
}

// newMemoryHandler creates an isolated, durable memory API under dir.
func newMemoryHandler(dir string) (http.Handler, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("memory directory is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve memory directory: %w", err)
	}
	if err := coordPrepareDataDir(abs); err != nil {
		return nil, err
	}
	h := &memoryHandler{path: filepath.Join(abs, "memory.json"), entries: make(map[string]memoryEntry)}
	fi, err := os.Lstat(h.path)
	if err == nil {
		if err := coordCheckOwnedRegularFile(fi, "memory file"); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(h.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil, fmt.Errorf("open memory file: %w", err)
		}
		defer f.Close()
		opened, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if err := coordCheckOwnedRegularFile(opened, "memory file"); err != nil {
			return nil, err
		}
		dec := json.NewDecoder(io.LimitReader(f, memoryFileLimit+1))
		var disk memoryDisk
		if err := dec.Decode(&disk); err != nil {
			return nil, fmt.Errorf("decode memory file: %w", err)
		}
		if opened.Size() > memoryFileLimit || dec.Decode(new(any)) != io.EOF {
			return nil, errors.New("invalid memory file size or trailing data")
		}
		for _, e := range disk.Entries {
			if _, ok := h.entries[e.ID]; ok {
				return nil, errors.New("duplicate memory id")
			}
			if e.ID == "" || e.Workspace == "" {
				return nil, errors.New("memory file contains invalid entry")
			}
			h.entries[e.ID] = e
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat memory file: %w", err)
	}
	return h, nil
}

func (h *memoryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/memory" || r.URL.Path == "/api/memory/" {
		switch r.Method {
		case http.MethodGet:
			h.list(w, r)
		case http.MethodPost:
			h.create(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/memory/"), "/"), "/")
	if len(parts) != 2 || (parts[1] != "update" && parts[1] != "delete") {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if parts[1] == "update" {
		h.update(w, r, parts[0])
	} else {
		h.delete(w, r, parts[0])
	}
}

func (h *memoryHandler) list(w http.ResponseWriter, r *http.Request) {
	workspace := strings.TrimSpace(r.URL.Query().Get("workspace"))
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if workspace == "" {
		coordWriteJSONError(w, http.StatusBadRequest, "workspace is required")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	items := make([]memoryEntry, 0)
	for _, e := range h.entries {
		if e.DeletedAt != nil || e.Workspace != workspace || (q != "" && !strings.Contains(strings.ToLower(e.Text+" "+e.Source), q)) {
			continue
		}
		items = append(items, e)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt.Before(items[j].CreatedAt) })
	coordWriteJSON(w, http.StatusOK, items)
}

type memoryRequest struct {
	Workspace     string  `json:"workspace"`
	Text          string  `json:"text"`
	Source        string  `json:"source"`
	SourceVersion string  `json:"source_version"`
	Due           *string `json:"due"`
	Revision      int64   `json:"revision"`
}

func (h *memoryHandler) create(w http.ResponseWriter, r *http.Request) {
	var req memoryRequest
	if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	req.Workspace = strings.TrimSpace(req.Workspace)
	req.Text = strings.TrimSpace(req.Text)
	req.Source = strings.TrimSpace(req.Source)
	if req.Workspace == "" || req.Text == "" || req.Source == "" {
		coordWriteJSONError(w, http.StatusBadRequest, "workspace, text, and source are required")
		return
	}
	due, err := memoryDue(req.Due)
	if err != nil {
		coordWriteJSONError(w, http.StatusBadRequest, "due must be RFC3339")
		return
	}
	id, err := memoryID()
	if err != nil {
		coordWriteJSONError(w, http.StatusInternalServerError, "could not create memory id")
		return
	}
	now := time.Now().UTC()
	e := memoryEntry{ID: id, Workspace: req.Workspace, Text: req.Text, Source: req.Source, SourceVersion: strings.TrimSpace(req.SourceVersion), Due: due, Revision: 1, CreatedAt: now, UpdatedAt: now}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.entries[id] = e
	if err := h.persistLocked(); err != nil {
		delete(h.entries, id)
		coordWriteJSONError(w, http.StatusInternalServerError, "could not save memory")
		return
	}
	coordWriteJSON(w, http.StatusCreated, e)
}

func (h *memoryHandler) update(w http.ResponseWriter, r *http.Request, id string) {
	var req memoryRequest
	if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	if req.Revision < 1 {
		coordWriteJSONError(w, http.StatusBadRequest, "revision is required")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	old, ok := h.entries[id]
	if !ok || old.DeletedAt != nil {
		coordWriteJSONError(w, http.StatusNotFound, "memory not found")
		return
	}
	if old.Revision != req.Revision {
		coordWriteJSONError(w, http.StatusConflict, "memory revision changed")
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		coordWriteJSONError(w, http.StatusBadRequest, "text is required")
		return
	}
	original := old
	old.Text = strings.TrimSpace(req.Text)
	if strings.TrimSpace(req.Source) != "" {
		old.Source = strings.TrimSpace(req.Source)
	}
	if req.SourceVersion != "" {
		old.SourceVersion = strings.TrimSpace(req.SourceVersion)
	}
	if req.Due != nil {
		due, err := memoryDue(req.Due)
		if err != nil {
			coordWriteJSONError(w, http.StatusBadRequest, "due must be RFC3339")
			return
		}
		old.Due = due
	}
	old.Revision++
	old.UpdatedAt = time.Now().UTC()
	h.entries[id] = old
	if err := h.persistLocked(); err != nil {
		h.entries[id] = original
		coordWriteJSONError(w, http.StatusInternalServerError, "could not save memory")
		return
	}
	coordWriteJSON(w, http.StatusOK, old)
}

func (h *memoryHandler) delete(w http.ResponseWriter, r *http.Request, id string) {
	var req memoryRequest
	if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	if req.Revision < 1 {
		coordWriteJSONError(w, http.StatusBadRequest, "revision is required")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	old, ok := h.entries[id]
	if !ok || old.DeletedAt != nil {
		coordWriteJSONError(w, http.StatusNotFound, "memory not found")
		return
	}
	if old.Revision != req.Revision {
		coordWriteJSONError(w, http.StatusConflict, "memory revision changed")
		return
	}
	now := time.Now().UTC()
	original := old
	old.Text, old.Source, old.SourceVersion, old.Due = "", "", "", nil
	old.DeletedAt = &now
	old.Revision++
	old.UpdatedAt = now
	h.entries[id] = old
	if err := h.persistLocked(); err != nil {
		h.entries[id] = original
		coordWriteJSONError(w, http.StatusInternalServerError, "could not save memory")
		return
	}
	coordWriteJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (h *memoryHandler) persistLocked() error {
	entries := make([]memoryEntry, 0, len(h.entries))
	for _, e := range h.entries {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	b, err := json.Marshal(memoryDisk{Entries: entries})
	if err != nil {
		return err
	}
	if len(b)+1 > memoryFileLimit {
		return errors.New("memory storage limit reached")
	}
	f, err := os.CreateTemp(filepath.Dir(h.path), ".memory-*.tmp")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err = f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(name, h.path)
}

func memoryDue(value *string) (*time.Time, error) {
	if value == nil {
		return nil, nil
	}
	s := *value
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, err
	}
	t = t.UTC()
	return &t, nil
}
func memoryID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
