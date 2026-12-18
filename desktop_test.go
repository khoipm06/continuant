package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/khoipm06/continuant/policy"
)

func newTestPolicyStore(t *testing.T) *policy.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "policy")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir policy dir: %v", err)
	}
	s, err := policy.Open(filepath.Join(dir, "actions.json"))
	if err != nil {
		t.Fatalf("policy.Open: %v", err)
	}
	return s
}

func newTestClientDesktopDriver(targetID, displayName string) *IsolatedOfficeDesktopDriver {
	return &IsolatedOfficeDesktopDriver{
		profile:     ProfileClientGranted,
		targetID:    targetID,
		displayName: displayName,
		connected:   true,
		snapshot: DesktopSnapshot{
			TargetID:    targetID,
			DisplayName: displayName,
			AppName:     "editor",
			WindowTitle: "Notes",
		},
		heldButtons: make(map[string]bool),
		heldKeys:    make(map[string]bool),
	}
}

func TestDesktopFailClosedUntilOwnerControlsAuthorized(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// Nil gate fails closed for input and client desktop.
	isoDriver, err := NewIsolatedOfficeDesktopDriver("office-1", "Server Office")
	if err != nil {
		t.Fatal(err)
	}
	defer isoDriver.Close()

	mgrNil := NewDesktopSessionManager(store, nil, clock)
	if _, err := mgrNil.RegisterTarget(DesktopTargetRegistration{
		ConnectionID: "desk:server",
		Profile:      ProfileServerIsolated,
		AccountID:    "sandbox-1",
		DisplayName:  "Server Office",
		TargetID:     "office-1",
		Driver:       isoDriver,
	}); err != nil {
		t.Fatal(err)
	}
	// Read-only isolated server session works by default, but AllowInput fails closed without owner controls.
	roSess, err := mgrNil.OpenSession(context.Background(), DesktopSessionRequest{})
	if err != nil {
		t.Fatalf("read-only isolated desktop should open by default: %v", err)
	}
	if roSess.Profile != ProfileServerIsolated {
		t.Fatalf("default profile = %q, want %q", roSess.Profile, ProfileServerIsolated)
	}
	if err := mgrNil.SendInput(context.Background(), roSess.ID, DesktopInputEvent{Kind: DesktopInputMouseMove, X: 10, Y: 10}); !errors.Is(err, ErrDesktopInputBlocked) {
		t.Fatalf("read-only input = %v, want ErrDesktopInputBlocked", err)
	}
	if _, err := mgrNil.OpenSession(context.Background(), DesktopSessionRequest{AllowInput: true}); !errors.Is(err, ErrOwnerControlsUnauthorized) {
		t.Fatalf("AllowInput without gate = %v, want ErrOwnerControlsUnauthorized", err)
	}

	// Hub starts unauthorized and rejects partial readiness (missing Stop/Activity/Handback).
	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-1",
		ActivityVisible: true,
		StopArmed:       false,
		HandbackReady:   true,
	}); !errors.Is(err, ErrOwnerControlsUnauthorized) {
		t.Fatalf("partial owner controls accepted: %v", err)
	}

	clientDriver := newTestClientDesktopDriver("laptop-display-1", "Owner Laptop")
	mgr := NewDesktopSessionManager(store, hub, clock)
	if _, err := mgr.RegisterTarget(DesktopTargetRegistration{
		ConnectionID: "desk:client",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-owner",
		DisplayName:  "Owner Laptop",
		TargetID:     "laptop-display-1",
		Driver:       clientDriver,
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.GrantClientDesktop(DesktopGrantRequest{
		GrantID:      "g-client",
		ConnectionID: "desk:client",
		AccountID:    "acct-owner",
		TargetID:     "laptop-display-1",
		Revision:     1,
	}); !errors.Is(err, ErrOwnerControlsUnauthorized) {
		t.Fatalf("grant before owner auth = %v, want ErrOwnerControlsUnauthorized", err)
	}
	if _, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "desk:client",
		ExplicitTaskRequest: true,
		AllowInput:          true,
		Revision:            1,
	}); !errors.Is(err, ErrOwnerControlsUnauthorized) {
		t.Fatalf("open client desktop before owner auth = %v, want ErrOwnerControlsUnauthorized", err)
	}
}

func TestDesktopSC3StopMouseInputImmediatelyOnDisconnectAndControlLoss(t *testing.T) {
	store := newTestPolicyStore(t)
	var mu sync.Mutex
	now := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-live",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "laptop-display-1",
		HeartbeatTTL:    10 * time.Second,
	}); err != nil {
		t.Fatal(err)
	}

	driver := newTestClientDesktopDriver("laptop-display-1", "Owner Laptop")
	mgr := NewDesktopSessionManager(store, hub, clock)
	if _, err := mgr.RegisterTarget(DesktopTargetRegistration{
		ConnectionID: "desk:client",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-owner",
		DisplayName:  "Owner Laptop",
		TargetID:     "laptop-display-1",
		Driver:       driver,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.GrantClientDesktop(DesktopGrantRequest{
		GrantID:      "grant-laptop",
		ConnectionID: "desk:client",
		AccountID:    "acct-owner",
		TargetID:     "laptop-display-1",
		Revision:     1,
	}); err != nil {
		t.Fatal(err)
	}

	// Implicit client attachment (ExplicitTaskRequest=false) must be denied.
	if _, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "desk:client",
		ExplicitTaskRequest: false,
		AllowInput:          true,
		Revision:            1,
	}); !errors.Is(err, ErrDesktopInputBlocked) {
		t.Fatalf("implicit client desktop open = %v, want ErrDesktopInputBlocked", err)
	}

	sess, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "desk:client",
		ExplicitTaskRequest: true,
		AllowInput:          true,
		Revision:            1,
	})
	if err != nil {
		t.Fatalf("OpenSession client desktop: %v", err)
	}

	// Simulate drag stream: mouse_down followed by mouse_move events; disconnect occurs on 3rd event!
	var moveCount int
	driver.sendHook = func(_ context.Context, _ DesktopInputEvent) error {
		moveCount++
		if moveCount == 3 {
			// Connection drops during the 3rd event before delivery.
			driver.SetConnected(false)
			mgr.NotifyDisconnect("desk:client", "client socket closed")
		}
		return nil
	}

	stream := []DesktopInputEvent{
		{Kind: DesktopInputMouseDown, X: 100, Y: 100, Button: "left"},
		{Kind: DesktopInputMouseMove, X: 110, Y: 100},
		{Kind: DesktopInputMouseMove, X: 120, Y: 100},
		{Kind: DesktopInputMouseMove, X: 130, Y: 100},
		{Kind: DesktopInputMouseMove, X: 140, Y: 100},
		{Kind: DesktopInputMouseUp, X: 140, Y: 100, Button: "left"},
	}

	sent, err := mgr.StreamMouse(context.Background(), sess.ID, stream, 0)
	if !errors.Is(err, ErrDesktopDisconnected) {
		t.Fatalf("StreamMouse after disconnect = %v, want ErrDesktopDisconnected", err)
	}
	if sent != 2 {
		t.Fatalf("StreamMouse sent %d events before stopping, want 2 (zero at/after disconnect)", sent)
	}
	if gotEvents := len(driver.Events()); gotEvents != 2 {
		t.Fatalf("driver received %d events, want 2", gotEvents)
	}
	heldBtns, heldKeys, releases := driver.HeldState()
	if heldBtns != 0 || heldKeys != 0 || releases == 0 {
		t.Fatalf("held state after disconnect: buttons=%d keys=%d releases=%d; want buttons=0 keys=0 releases>0", heldBtns, heldKeys, releases)
	}
	// Any subsequent mouse event must fail immediately.
	if err := mgr.SendInput(context.Background(), sess.ID, DesktopInputEvent{Kind: DesktopInputMouseMove, X: 200, Y: 200}); !errors.Is(err, ErrDesktopDisconnected) {
		t.Fatalf("post-disconnect SendInput = %v, want ErrDesktopDisconnected", err)
	}

	// Reconnect and test owner control loss (heartbeat timeout) + owner Stop.
	driver.sendHook = nil
	driver.SetConnected(true)
	sess2, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "desk:client",
		ExplicitTaskRequest: true,
		AllowInput:          true,
		Revision:            1,
	})
	if err != nil {
		t.Fatalf("OpenSession 2: %v", err)
	}
	if err := mgr.SendInput(context.Background(), sess2.ID, DesktopInputEvent{Kind: DesktopInputMouseDown, X: 50, Y: 50, Button: "left"}); err != nil {
		t.Fatalf("mouse_down: %v", err)
	}
	// Advance clock past 10s heartbeat TTL -> control loss!
	mu.Lock()
	now = now.Add(11 * time.Second)
	mu.Unlock()
	if err := mgr.SendInput(context.Background(), sess2.ID, DesktopInputEvent{Kind: DesktopInputMouseMove, X: 60, Y: 60}); !errors.Is(err, ErrControlLoss) {
		t.Fatalf("SendInput after heartbeat expiry = %v, want ErrControlLoss", err)
	}
	heldBtns, _, _ = driver.HeldState()
	if heldBtns != 0 {
		t.Fatalf("mouse button remained held after control loss: %d", heldBtns)
	}
	v2, _ := mgr.Session(sess2.ID)
	if v2.State != DesktopStateControlLost || v2.HandbackReason != HandbackControlLoss {
		t.Fatalf("session state after control loss = %+v", v2)
	}

	// Re-authorize and verify immediate Owner Stop releases inputs.
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-live-2",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "laptop-display-1",
		HeartbeatTTL:    10 * time.Second,
	}); err != nil {
		t.Fatal(err)
	}
	sess3, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "desk:client",
		ExplicitTaskRequest: true,
		AllowInput:          true,
		Revision:            1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.SendInput(context.Background(), sess3.ID, DesktopInputEvent{Kind: DesktopInputMouseDown, X: 20, Y: 20, Button: "right"}); err != nil {
		t.Fatal(err)
	}
	hub.Stop("emergency stop button pressed")
	heldBtns, _, _ = driver.HeldState()
	if heldBtns != 0 {
		t.Fatalf("mouse button remained held after owner stop: %d", heldBtns)
	}
	if err := mgr.SendInput(context.Background(), sess3.ID, DesktopInputEvent{Kind: DesktopInputMouseMove, X: 25, Y: 25}); !errors.Is(err, ErrOwnerStopped) {
		t.Fatalf("SendInput after stop = %v, want ErrOwnerStopped", err)
	}
}

func TestDesktopSC3NeverSilentlySwitchTargetsAndHaltOnReplacement(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 6, 30, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-1",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "display-A",
	}); err != nil {
		t.Fatal(err)
	}

	isoDriver, err := NewIsolatedOfficeDesktopDriver("office-iso", "Office")
	if err != nil {
		t.Fatal(err)
	}
	defer isoDriver.Close()

	clientA := newTestClientDesktopDriver("display-A", "Primary Desktop")
	clientB := newTestClientDesktopDriver("display-B", "Primary Desktop") // Identical display name!

	mgr := NewDesktopSessionManager(store, hub, clock)
	if _, err := mgr.RegisterTarget(DesktopTargetRegistration{
		ConnectionID: "desk:server",
		Profile:      ProfileServerIsolated,
		AccountID:    "sandbox",
		DisplayName:  "Office",
		TargetID:     "office-iso",
		Driver:       isoDriver,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RegisterTarget(DesktopTargetRegistration{
		ConnectionID: "desk:client",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-A",
		DisplayName:  "Primary Desktop",
		TargetID:     "display-A",
		Driver:       clientA,
	}); err != nil {
		t.Fatal(err)
	}

	// Requesting isolated profile on client connection must NEVER silently switch.
	if _, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		Profile:      ProfileServerIsolated,
		ConnectionID: "desk:client",
	}); !errors.Is(err, ErrTargetSwitchBlocked) {
		t.Fatalf("cross-profile open = %v, want ErrTargetSwitchBlocked", err)
	}

	if _, err := mgr.GrantClientDesktop(DesktopGrantRequest{
		GrantID:      "grant-A",
		ConnectionID: "desk:client",
		AccountID:    "acct-A",
		TargetID:     "display-A",
		Revision:     1,
	}); err != nil {
		t.Fatal(err)
	}
	sessA, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "desk:client",
		ExplicitTaskRequest: true,
		AllowInput:          true,
		Revision:            1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.SendInput(context.Background(), sessA.ID, DesktopInputEvent{Kind: DesktopInputMouseMove, X: 10, Y: 10}); err != nil {
		t.Fatal(err)
	}

	// Replace connection with Account B using IDENTICAL display name "Primary Desktop".
	gen2, err := mgr.ReplaceTarget("desk:client", "acct-B", "Primary Desktop", "display-B", clientB)
	if err != nil {
		t.Fatalf("ReplaceTarget: %v", err)
	}
	if gen2 != 2 {
		t.Fatalf("generation = %d, want 2", gen2)
	}

	viewA, _ := mgr.Session(sessA.ID)
	if viewA.State != DesktopStateTargetReplaced || viewA.StoppedTarget != "display-A" || !viewA.RequiresReselection {
		t.Fatalf("replaced session view = %+v, want stopped target display-A + RequiresReselection", viewA)
	}

	// Old session input must be blocked; neither clientA nor clientB receives further input!
	if err := mgr.SendInput(context.Background(), sessA.ID, DesktopInputEvent{Kind: DesktopInputMouseClick, X: 10, Y: 10, Button: "left"}); !errors.Is(err, ErrTargetReplaced) {
		t.Fatalf("input after replacement = %v, want ErrTargetReplaced", err)
	}
	if len(clientA.Events()) != 1 || len(clientB.Events()) != 0 {
		t.Fatalf("events after replacement: A=%d B=%d, want A=1 B=0", len(clientA.Events()), len(clientB.Events()))
	}

	// Attempting to open session on B without fresh target selection + fresh grant must fail!
	if _, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "desk:client",
		ExplicitTaskRequest: true,
		AllowInput:          true,
		Revision:            1,
	}); !errors.Is(err, ErrTargetSwitchBlocked) {
		t.Fatalf("open B without reselection = %v, want ErrTargetSwitchBlocked", err)
	}

	// Even after owner explicitly selects B, old grant from gen 1 cannot authorize gen 2.
	if err := hub.SelectTarget("ctrl-1", "display-B"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "desk:client",
		ExplicitTaskRequest: true,
		AllowInput:          true,
		Revision:            1,
	}); !errors.Is(err, policy.ErrApprovalRequired) {
		t.Fatalf("open B without fresh grant = %v, want policy.ErrApprovalRequired", err)
	}
}

func TestDesktopHandbackOnAuthPromptSecretsAndWorkspaceCleanup(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 7, 0, 0, 0, time.UTC)
	hub := NewOwnerControlHub(func() time.Time { return now })
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-1",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
	}); err != nil {
		t.Fatal(err)
	}

	isoDriver, err := NewIsolatedOfficeDesktopDriver("office-1", "Isolated Office")
	if err != nil {
		t.Fatal(err)
	}
	wsDir := isoDriver.WorkspaceDir()
	if info, err := os.Stat(wsDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("isolated workspace dir %q stat = %v %v", wsDir, info, err)
	}

	mgr := NewDesktopSessionManager(store, hub, func() time.Time { return now })
	if _, err := mgr.RegisterTarget(DesktopTargetRegistration{
		ConnectionID: "desk:server",
		Profile:      ProfileServerIsolated,
		AccountID:    "sandbox-1",
		DisplayName:  "Isolated Office",
		TargetID:     "office-1",
		Driver:       isoDriver,
	}); err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		AllowInput: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Secret text cannot be typed automatically.
	if err := mgr.SendInput(context.Background(), sess.ID, DesktopInputEvent{
		Kind: DesktopInputKeyType,
		Text: "password=supersecret123",
	}); !errors.Is(err, ErrDesktopInputBlocked) {
		t.Fatalf("secret typing = %v, want ErrDesktopInputBlocked", err)
	}

	// MFA/CAPTCHA/privilege prompt triggers immediate handback and releases inputs.
	isoDriver.SetSnapshot(DesktopSnapshot{
		TargetID:    "office-1",
		DisplayName: "Isolated Office",
		AppName:     "polkit-agent",
		WindowTitle: "Authentication Required — Enter password",
	})
	if err := mgr.SendInput(context.Background(), sess.ID, DesktopInputEvent{
		Kind:   DesktopInputMouseClick,
		X:      40,
		Y:      40,
		Button: "left",
	}); !errors.Is(err, ErrHandbackRequired) {
		t.Fatalf("input during privilege prompt = %v, want ErrHandbackRequired", err)
	}
	view, _ := mgr.Session(sess.ID)
	if view.State != DesktopStateHandback || view.HandbackReason != HandbackPrivilegePrompt {
		t.Fatalf("handback session view = %+v", view)
	}

	// Activity log redacts secrets and records handback.
	hub.RecordActivity(ActivityEvent{
		Subsystem: "desktop",
		Operation: "audit",
		State:     "note",
		Detail:    "token=supersecret999 Bearer abcdefghijkl",
	})
	for _, ev := range hub.Activity() {
		if strings.Contains(ev.Detail, "supersecret999") || strings.Contains(ev.Detail, "abcdefghijkl") {
			t.Fatalf("activity leaked secret: %+v", ev)
		}
	}

	// Closing isolated server driver removes disposable workspace directory.
	if err := isoDriver.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(wsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disposable workspace dir %q still exists after Close", wsDir)
	}
}

func TestDesktopRevokeGrantAndAsyncDisconnectMidMouseStream(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 7, 15, 0, 0, time.UTC)
	hub := NewOwnerControlHub(func() time.Time { return now })
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-async",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "client-display-async",
	}); err != nil {
		t.Fatal(err)
	}

	driver := newTestClientDesktopDriver("client-display-async", "Laptop")
	mgr := NewDesktopSessionManager(store, hub, func() time.Time { return now })
	if _, err := mgr.RegisterTarget(DesktopTargetRegistration{
		ConnectionID: "desk:client-async",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-owner",
		DisplayName:  "Laptop",
		TargetID:     "client-display-async",
		Driver:       driver,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.GrantClientDesktop(DesktopGrantRequest{
		GrantID:      "grant-async",
		ConnectionID: "desk:client-async",
		AccountID:    "acct-owner",
		TargetID:     "client-display-async",
		Revision:     1,
	}); err != nil {
		t.Fatal(err)
	}

	sess, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "desk:client-async",
		ExplicitTaskRequest: true,
		AllowInput:          true,
		Revision:            1,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Stream 20 mouse moves with 15ms delay; revoke grant after first event lands.
	events := make([]DesktopInputEvent, 0, 21)
	events = append(events, DesktopInputEvent{Kind: DesktopInputMouseDown, X: 10, Y: 10, Button: "left"})
	for i := 0; i < 20; i++ {
		events = append(events, DesktopInputEvent{Kind: DesktopInputMouseMove, X: 10 + i*5, Y: 10})
	}

	done := make(chan struct {
		sent int
		err  error
	}, 1)
	go func() {
		sent, err := mgr.StreamMouse(context.Background(), sess.ID, events, 15*time.Millisecond)
		done <- struct {
			sent int
			err  error
		}{sent, err}
	}()

	time.Sleep(25 * time.Millisecond)
	if err := mgr.RevokeGrant("grant-async", "owner revoked grant mid-drag"); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}

	res := <-done
	if !errors.Is(res.err, ErrSessionRevoked) {
		t.Fatalf("StreamMouse after grant revoke = %v, want ErrSessionRevoked", res.err)
	}
	if res.sent >= len(events) {
		t.Fatalf("StreamMouse sent all %d events despite mid-stream revocation", res.sent)
	}
	heldBtns, _, releases := driver.HeldState()
	if heldBtns != 0 || releases == 0 {
		t.Fatalf("expected mouse buttons released on revoke, got held=%d releases=%d", heldBtns, releases)
	}
}

func TestDesktopHTTPHandlerFailClosedAndStop(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := NewOwnerControlHub(clock)
	isoDriver, err := NewIsolatedOfficeDesktopDriver("office-http", "Isolated HTTP Office")
	if err != nil {
		t.Fatal(err)
	}
	defer isoDriver.Close()

	mgr := NewDesktopSessionManager(store, hub, clock)
	if _, err := mgr.RegisterTarget(DesktopTargetRegistration{
		ConnectionID: "desk:iso",
		Profile:      ProfileServerIsolated,
		AccountID:    "sandbox-1",
		DisplayName:  "Isolated HTTP Office",
		TargetID:     "office-http",
		Driver:       isoDriver,
	}); err != nil {
		t.Fatal(err)
	}
	h := mgr.Handler()

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Opening session with AllowInput fails closed (403) before owner controls authorized.
	if w := doReq(http.MethodPost, "/api/desktop/sessions", `{"allow_input":true}`); w.Code != http.StatusForbidden {
		t.Fatalf("open input session before auth = %d %s, want 403", w.Code, w.Body.String())
	}

	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID: "owner-1", ControlID: "ctrl-desk-http",
		ActivityVisible: true, StopArmed: true, HandbackReady: true,
	}); err != nil {
		t.Fatal(err)
	}

	w := doReq(http.MethodPost, "/api/desktop/sessions", `{"allow_input":true}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("open session = %d %s", w.Code, w.Body.String())
	}
	var view DesktopSessionView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if w := doReq(http.MethodPost, "/api/desktop/sessions/"+view.ID+"/input", `{"kind":"mouse_move","x":25,"y":30}`); w.Code != http.StatusOK {
		t.Fatalf("send input = %d %s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/api/desktop/sessions/"+view.ID+"/stop", `{"reason":"owner stop"}`); w.Code != http.StatusOK {
		t.Fatalf("stop session = %d %s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/api/desktop/sessions/"+view.ID+"/input", `{"kind":"mouse_move","x":30,"y":30}`); w.Code != http.StatusForbidden {
		t.Fatalf("input after stop = %d %s, want 403", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodGet, "/api/desktop/activity", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), view.ID) {
		t.Fatalf("activity = %d %s", w.Code, w.Body.String())
	}
}

type inspectClockAdvanceDriver struct {
	*IsolatedOfficeDesktopDriver
	onInspect func()
}

func (d *inspectClockAdvanceDriver) Inspect(ctx context.Context) (DesktopSnapshot, error) {
	if d.onInspect != nil {
		d.onInspect()
	}
	return d.IsolatedOfficeDesktopDriver.Inspect(ctx)
}

type latchIgnoringCancelDriver struct {
	*IsolatedOfficeDesktopDriver
	onSend func()
}

func (d *latchIgnoringCancelDriver) SendInput(_ context.Context, ev DesktopInputEvent) error {
	if d.onSend != nil {
		d.onSend()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || !d.connected {
		return ErrDesktopDisconnected
	}
	switch ev.Kind {
	case DesktopInputMouseDown:
		d.heldButtons[ev.Button] = true
	case DesktopInputKeyDown:
		d.heldKeys[ev.Key] = true
	}
	d.events = append(d.events, ev)
	return nil
}

// Regression for P0 #2: heartbeat expiry during OpenSession (after Inspect and with active
// stop subscribers) MUST fail closed with ErrControlLoss without self-deadlocking on m.mu.
func TestDesktopOpenSessionHeartbeatExpiryNoDeadlock(t *testing.T) {
	store := newTestPolicyStore(t)
	var clkMu sync.Mutex
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		now = now.Add(d)
		clkMu.Unlock()
	}

	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-hb-desk",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "laptop-hb-1",
		HeartbeatTTL:    5 * time.Second,
	}); err != nil {
		t.Fatal(err)
	}

	baseDriver := newTestClientDesktopDriver("laptop-hb-1", "Owner Laptop")
	var expireOnSecondInspect sync.Once
	inspectCalls := 0
	var inspectMu sync.Mutex
	wrapped := &inspectClockAdvanceDriver{
		IsolatedOfficeDesktopDriver: baseDriver,
		onInspect: func() {
			inspectMu.Lock()
			inspectCalls++
			call := inspectCalls
			inspectMu.Unlock()
			if call == 2 {
				expireOnSecondInspect.Do(func() {
					advance(6 * time.Second)
				})
			}
		},
	}

	mgr := NewDesktopSessionManager(store, hub, clock)
	if _, err := mgr.RegisterTarget(DesktopTargetRegistration{
		ConnectionID: "desk:hb",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-hb",
		DisplayName:  "Owner Laptop",
		TargetID:     "laptop-hb-1",
		Driver:       wrapped,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.GrantClientDesktop(DesktopGrantRequest{
		GrantID:      "grant-hb",
		ConnectionID: "desk:hb",
		AccountID:    "acct-hb",
		TargetID:     "laptop-hb-1",
		Revision:     1,
	}); err != nil {
		t.Fatal(err)
	}

	// Open session #1 so a live DesktopSessionManager stop subscriber is registered on hub.
	sess1, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "desk:hb",
		ExplicitTaskRequest: true,
		AllowInput:          true,
		Revision:            1,
	})
	if err != nil {
		t.Fatalf("OpenSession 1: %v", err)
	}

	// Open session #2; heartbeat expires inside Inspect before session registration.
	done := make(chan error, 1)
	go func() {
		_, openErr := mgr.OpenSession(context.Background(), DesktopSessionRequest{
			Profile:             ProfileClientGranted,
			ConnectionID:        "desk:hb",
			ExplicitTaskRequest: true,
			AllowInput:          true,
			Revision:            1,
		})
		done <- openErr
	}()

	select {
	case openErr := <-done:
		if !errors.Is(openErr, ErrControlLoss) {
			t.Fatalf("OpenSession after heartbeat expiry = %v, want ErrControlLoss", openErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DEADLOCK: DesktopSessionManager.OpenSession deadlocked on owner heartbeat expiry")
	}

	// Existing session #1 must transition to control_lost via stop callback promptly.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if v, ok := mgr.Session(sess1.ID); ok && v.State == DesktopStateControlLost {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	v, _ := mgr.Session(sess1.ID)
	t.Fatalf("existing session state = %+v, want DesktopStateControlLost", v)
}

// Regression for P1 #6: DesktopSessionManager.ReplaceTarget MUST call policy.Store.ReplaceConnection
// so ConnectionBinding.Account updates from old account to new account.
func TestDesktopReplaceTargetUpdatesPolicyConnectionAccount(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 8, 15, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	if _, err := store.BindConnection("desk:acct", "acct-A", "Primary Desktop", "", ""); err != nil {
		t.Fatalf("BindConnection: %v", err)
	}
	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-rep",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "disp-A",
	}); err != nil {
		t.Fatal(err)
	}

	mgr := NewDesktopSessionManager(store, hub, clock)
	if _, err := mgr.RegisterTarget(DesktopTargetRegistration{
		ConnectionID: "desk:acct",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-A",
		DisplayName:  "Primary Desktop",
		TargetID:     "disp-A",
		Driver:       newTestClientDesktopDriver("disp-A", "Primary Desktop"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.GrantClientDesktop(DesktopGrantRequest{
		GrantID:      "grant-A",
		ConnectionID: "desk:acct",
		AccountID:    "acct-A",
		TargetID:     "disp-A",
		Revision:     1,
	}); err != nil {
		t.Fatal(err)
	}

	gen2, err := mgr.ReplaceTarget("desk:acct", "acct-B", "Primary Desktop", "disp-B", newTestClientDesktopDriver("disp-B", "Primary Desktop"))
	if err != nil {
		t.Fatalf("ReplaceTarget: %v", err)
	}
	if gen2 != 2 {
		t.Fatalf("gen2 = %d, want 2", gen2)
	}
	binding, ok := store.Connection("desk:acct")
	if !ok || binding.Account != "acct-B" || binding.Generation != 2 {
		t.Fatalf("policy ConnectionBinding after ReplaceTarget = %+v (ok=%v), want Account=acct-B Generation=2", binding, ok)
	}

	// Fresh target selection + grant for acct-B must now succeed against the updated policy binding.
	if err := hub.SelectTarget("ctrl-rep", "disp-B"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.GrantClientDesktop(DesktopGrantRequest{
		GrantID:      "grant-B",
		ConnectionID: "desk:acct",
		AccountID:    "acct-B",
		TargetID:     "disp-B",
		Revision:     1,
	}); err != nil {
		t.Fatalf("GrantClientDesktop for acct-B after ReplaceTarget failed: %v", err)
	}
	if _, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "desk:acct",
		ExplicitTaskRequest: true,
		AllowInput:          true,
		Revision:            1,
	}); err != nil {
		t.Fatalf("OpenSession for acct-B after fresh grant failed: %v", err)
	}
}

// Regression for P1 #13: concurrent owner stop/release during SendInput(MouseDown/KeyDown)
// must NEVER leave held buttons or keys latched after ReleaseAllInputs runs.
func TestDesktopSendInputCancellationNeverLatchesHeldInput(t *testing.T) {
	now := time.Date(2026, 12, 18, 8, 30, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	t.Run("isolated_driver_rechecks_ctx_under_lock", func(t *testing.T) {
		store := newTestPolicyStore(t)
		hub := NewOwnerControlHub(clock)
		if _, err := hub.Authorize(OwnerControlAuthConfig{
			OwnerID:         "owner-1",
			ControlID:       "ctrl-race-1",
			ActivityVisible: true,
			StopArmed:       true,
			HandbackReady:   true,
			SelectedTarget:  "disp-race-1",
		}); err != nil {
			t.Fatal(err)
		}

		driver := newTestClientDesktopDriver("disp-race-1", "Race Display")
		inHook := make(chan struct{})
		releaseHook := make(chan struct{})
		driver.sendHook = func(_ context.Context, _ DesktopInputEvent) error {
			close(inHook)
			<-releaseHook
			return nil
		}

		mgr := NewDesktopSessionManager(store, hub, clock)
		if _, err := mgr.RegisterTarget(DesktopTargetRegistration{
			ConnectionID: "desk:race",
			Profile:      ProfileClientGranted,
			AccountID:    "acct-race",
			DisplayName:  "Race Display",
			TargetID:     "disp-race-1",
			Driver:       driver,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.GrantClientDesktop(DesktopGrantRequest{
			GrantID:      "grant-race-1",
			ConnectionID: "desk:race",
			AccountID:    "acct-race",
			TargetID:     "disp-race-1",
			Revision:     1,
		}); err != nil {
			t.Fatal(err)
		}
		sess, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
			Profile:             ProfileClientGranted,
			ConnectionID:        "desk:race",
			ExplicitTaskRequest: true,
			AllowInput:          true,
			Revision:            1,
		})
		if err != nil {
			t.Fatal(err)
		}

		errCh := make(chan error, 1)
		go func() {
			errCh <- mgr.SendInput(context.Background(), sess.ID, DesktopInputEvent{
				Kind:   DesktopInputMouseDown,
				X:      42,
				Y:      42,
				Button: "left",
			})
		}()

		<-inHook
		hub.Stop("stop during in-flight MouseDown")
		close(releaseHook)

		if err := <-errCh; !errors.Is(err, ErrOwnerStopped) {
			t.Fatalf("SendInput after concurrent stop = %v, want ErrOwnerStopped", err)
		}
		heldBtns, heldKeys, releases := driver.HeldState()
		if heldBtns != 0 || heldKeys != 0 || releases == 0 {
			t.Fatalf("held state after concurrent stop: buttons=%d keys=%d releases=%d; want 0/0/>0", heldBtns, heldKeys, releases)
		}
	})

	t.Run("custom_driver_ignoring_cancel_is_re_released_by_manager", func(t *testing.T) {
		store := newTestPolicyStore(t)
		hub := NewOwnerControlHub(clock)
		if _, err := hub.Authorize(OwnerControlAuthConfig{
			OwnerID:         "owner-1",
			ControlID:       "ctrl-race-2",
			ActivityVisible: true,
			StopArmed:       true,
			HandbackReady:   true,
			SelectedTarget:  "disp-race-2",
		}); err != nil {
			t.Fatal(err)
		}

		base := newTestClientDesktopDriver("disp-race-2", "Custom Display")
		inSend := make(chan struct{})
		releaseSend := make(chan struct{})
		drv := &latchIgnoringCancelDriver{
			IsolatedOfficeDesktopDriver: base,
			onSend: func() {
				close(inSend)
				<-releaseSend
			},
		}

		mgr := NewDesktopSessionManager(store, hub, clock)
		if _, err := mgr.RegisterTarget(DesktopTargetRegistration{
			ConnectionID: "desk:race2",
			Profile:      ProfileClientGranted,
			AccountID:    "acct-race2",
			DisplayName:  "Custom Display",
			TargetID:     "disp-race-2",
			Driver:       drv,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.GrantClientDesktop(DesktopGrantRequest{
			GrantID:      "grant-race-2",
			ConnectionID: "desk:race2",
			AccountID:    "acct-race2",
			TargetID:     "disp-race-2",
			Revision:     1,
		}); err != nil {
			t.Fatal(err)
		}
		sess, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
			Profile:             ProfileClientGranted,
			ConnectionID:        "desk:race2",
			ExplicitTaskRequest: true,
			AllowInput:          true,
			Revision:            1,
		})
		if err != nil {
			t.Fatal(err)
		}

		errCh := make(chan error, 1)
		go func() {
			errCh <- mgr.SendInput(context.Background(), sess.ID, DesktopInputEvent{
				Kind: DesktopInputKeyDown,
				Key:  "Shift",
			})
		}()

		<-inSend
		hub.Stop("stop during in-flight KeyDown on custom driver")
		close(releaseSend)

		if err := <-errCh; !errors.Is(err, ErrOwnerStopped) {
			t.Fatalf("SendInput after concurrent stop = %v, want ErrOwnerStopped", err)
		}
		heldBtns, heldKeys, releases := base.HeldState()
		if heldBtns != 0 || heldKeys != 0 || releases < 2 {
			t.Fatalf("held state after custom driver stop: buttons=%d keys=%d releases=%d; want 0/0/>=2", heldBtns, heldKeys, releases)
		}
	})
}

// Regression for P1 #6: GrantClientDesktop and OpenSession must populate matching
// Device and Origin from policy.Store's ConnectionBinding so non-empty bindings
// authorize cleanly and drift in Device/Origin still fails closed.
func TestDesktopClientGrantBindsConnectionDeviceAndOrigin(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 9, 50, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	if _, err := store.BindConnection("desk:bound", "acct-A", "Work Desktop", "laptop-work", "https://desktop.example.com"); err != nil {
		t.Fatalf("BindConnection: %v", err)
	}
	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-bound-desk",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "disp-bound-A",
	}); err != nil {
		t.Fatal(err)
	}

	driver := newTestClientDesktopDriver("disp-bound-A", "Work Desktop")
	mgr := NewDesktopSessionManager(store, hub, clock)
	if _, err := mgr.RegisterTarget(DesktopTargetRegistration{
		ConnectionID: "desk:bound",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-A",
		DisplayName:  "Work Desktop",
		TargetID:     "disp-bound-A",
		Driver:       driver,
	}); err != nil {
		t.Fatal(err)
	}

	act, err := mgr.GrantClientDesktop(DesktopGrantRequest{
		GrantID:      "grant-desk-bound",
		ConnectionID: "desk:bound",
		AccountID:    "acct-A",
		TargetID:     "disp-bound-A",
		Revision:     1,
	})
	if err != nil {
		t.Fatalf("GrantClientDesktop with Device/Origin binding: %v", err)
	}
	if act.Device != "laptop-work" || act.Origin != "https://desktop.example.com" {
		t.Fatalf("action Device/Origin = (%q, %q), want (laptop-work, https://desktop.example.com)", act.Device, act.Origin)
	}

	sess, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "desk:bound",
		ExplicitTaskRequest: true,
		AllowInput:          true,
		Revision:            1,
	})
	if err != nil {
		t.Fatalf("OpenSession with Device/Origin binding: %v", err)
	}
	if err := mgr.SendInput(context.Background(), sess.ID, DesktopInputEvent{
		Kind: DesktopInputMouseMove,
		X:    12,
		Y:    24,
	}); err != nil {
		t.Fatalf("SendInput with matching Device/Origin binding: %v", err)
	}

	// Rebinding Device invalidates active session and old exact-action grant.
	if _, err := store.BindConnection("desk:bound", "acct-A", "Work Desktop", "laptop-other", "https://desktop.example.com"); err != nil {
		t.Fatalf("rebind device: %v", err)
	}
	if err := mgr.SendInput(context.Background(), sess.ID, DesktopInputEvent{
		Kind: DesktopInputMouseMove,
		X:    30,
		Y:    40,
	}); !errors.Is(err, policy.ErrStale) {
		t.Fatalf("SendInput after device rebind = %v, want policy.ErrStale", err)
	}
	if _, err := mgr.OpenSession(context.Background(), DesktopSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "desk:bound",
		ExplicitTaskRequest: true,
		AllowInput:          true,
		Revision:            1,
	}); !errors.Is(err, policy.ErrApprovalRequired) {
		t.Fatalf("OpenSession after device rebind without fresh grant = %v, want policy.ErrApprovalRequired", err)
	}
}
