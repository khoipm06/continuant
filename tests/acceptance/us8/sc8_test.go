package us8_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	root := filepath.Clean(filepath.Join(dir, "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("locate repo root %s: %v", root, err)
	}
	return root
}

func TestUS8InstallablePWAAssets(t *testing.T) {
	root := repoRoot(t)

	indexBytes, err := os.ReadFile(filepath.Join(root, "index.html"))
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	indexHTML := string(indexBytes)

	requiredHead := []string{
		`rel="manifest"`,
		`/manifest.webmanifest`,
		`name="theme-color"`,
		`name="viewport"`,
		`/sw.js`,
	}
	for _, needle := range requiredHead {
		if !strings.Contains(indexHTML, needle) {
			t.Errorf("index.html missing required PWA marker %q", needle)
		}
	}

	// Never use innerHTML or browser persistent storage for owner credentials.
	forbidden := []string{
		".innerHTML",
		".outerHTML",
		"insertAdjacentHTML",
		"localStorage",
		"sessionStorage",
	}
	for _, bad := range forbidden {
		if strings.Contains(indexHTML, bad) {
			t.Errorf("index.html contains forbidden pattern %q", bad)
		}
	}

	// Verify Web App Manifest.
	manifestPath := filepath.Join(root, "web", "manifest.webmanifest")
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest.webmanifest: %v", err)
	}
	var manifest struct {
		Name            string `json:"name"`
		ShortName       string `json:"short_name"`
		StartURL        string `json:"start_url"`
		Scope           string `json:"scope"`
		Display         string `json:"display"`
		ThemeColor      string `json:"theme_color"`
		BackgroundColor string `json:"background_color"`
		Icons           []struct {
			Src     string `json:"src"`
			Sizes   string `json:"sizes"`
			Type    string `json:"type"`
			Purpose string `json:"purpose"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatalf("parse manifest.webmanifest: %v", err)
	}
	if manifest.Name == "" || manifest.ShortName == "" {
		t.Errorf("manifest name/short_name required: %+v", manifest)
	}
	if manifest.StartURL != "/" || manifest.Display != "standalone" {
		t.Errorf("manifest start_url=%q display=%q; want / and standalone", manifest.StartURL, manifest.Display)
	}
	if manifest.ThemeColor == "" || manifest.BackgroundColor == "" {
		t.Errorf("manifest colors required")
	}

	var has192, has512, hasMaskable bool
	for _, icon := range manifest.Icons {
		if !strings.HasPrefix(icon.Src, "/web/") {
			t.Errorf("icon src %q should live under /web/", icon.Src)
			continue
		}
		diskPath := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(icon.Src, "/")))
		data, err := os.ReadFile(diskPath)
		if err != nil {
			t.Errorf("missing manifest icon %s: %v", diskPath, err)
			continue
		}
		if strings.Contains(icon.Purpose, "maskable") {
			hasMaskable = true
		}
		if icon.Type == "image/png" {
			w, h, ok := pngDimensions(data)
			if !ok {
				t.Errorf("icon %s is not a valid PNG", icon.Src)
				continue
			}
			if w == 192 && h == 192 {
				has192 = true
			}
			if w == 512 && h == 512 {
				has512 = true
			}
		}
	}
	if !has192 || !has512 || !hasMaskable {
		t.Errorf("manifest icons incomplete: has192=%v has512=%v hasMaskable=%v", has192, has512, hasMaskable)
	}

	// Verify Service Worker exists and enforces privacy boundaries.
	swPath := filepath.Join(root, "web", "sw.js")
	swBytes, err := os.ReadFile(swPath)
	if err != nil {
		t.Fatalf("read web/sw.js: %v", err)
	}
	sw := string(swBytes)
	for _, token := range []string{`addEventListener("install"`, `addEventListener("activate"`, `addEventListener("fetch"`, `addEventListener("push"`, `addEventListener("notificationclick"`, `/api/`} {
		if !strings.Contains(sw, token) {
			t.Errorf("web/sw.js missing expected handler/guard %q", token)
		}
	}
}

func TestUS8WorkspaceViewsAndControlsMarkup(t *testing.T) {
	root := repoRoot(t)
	indexBytes, err := os.ReadFile(filepath.Join(root, "index.html"))
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	html := string(indexBytes)

	requiredViews := []string{
		`data-view="inbox"`,
		`data-view="tasks"`,
		`data-view="memory"`,
		`data-view="workspace"`,
		`data-view="activity"`,
		`data-view="connections"`,
	}
	for _, view := range requiredViews {
		if !strings.Contains(html, view) {
			t.Errorf("index.html missing required FR-8 view marker %q", view)
		}
	}

	requiredControls := []string{
		`id="media-camera-btn"`,
		`id="media-screen-btn"`,
		`id="media-upload-input"`,
		`id="media-interrupt-speech-btn"`,
		`id="media-stop-all-btn"`,
		`id="takeover-handback-btn"`,
		`id="push-subscribe-btn"`,
		`id="passkey-register-btn"`,
		`id="device-handoff-btn"`,
	}
	for _, id := range requiredControls {
		if !strings.Contains(html, id) {
			t.Errorf("index.html missing required multimodal/secure control %q", id)
		}
	}
}

func TestSC8ClientMultimodalAndPushBehavior(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available in PATH; skipping JS behavioral harness")
	}
	root := repoRoot(t)
	script := filepath.Join(root, "tests", "acceptance", "us8", "sc8_client_test.mjs")
	cmd := exec.Command(nodeBin, script, root)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("SC-8 client behavioral test failed:\n%s\nerr: %v", string(out), err)
	}
}

func pngDimensions(data []byte) (int, int, bool) {
	sig := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	if len(data) < 24 || !bytes.Equal(data[:8], sig) {
		return 0, 0, false
	}
	if string(data[12:16]) != "IHDR" {
		return 0, 0, false
	}
	w := int(binary.BigEndian.Uint32(data[16:20]))
	h := int(binary.BigEndian.Uint32(data[20:24]))
	return w, h, w > 0 && h > 0
}
