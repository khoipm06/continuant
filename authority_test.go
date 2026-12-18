package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/khoipm06/continuant/policy"
)

func TestHTTPActionsOutboxReconciliationRedactionAndRecipientVoiding(t *testing.T) {
	dir := testPrivateDir(t)
	st, err := openStore(dir, nil)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer st.Close()

	var dispatches atomic.Int32
	var failNext atomic.Bool
	failNext.Store(true)

	srv, err := newServer(st, ServerConfig{
		OwnerToken: testOwnerToken,
		ActionDispatcher: func(ctx context.Context, intentID string, action policy.Action) (string, error) {
			dispatches.Add(1)
			if failNext.Load() {
				return "", errors.New("connection dropped after provider accepted")
			}
			return "delivered Bearer " + testOwnerToken + " api_key=sk-secret-abc1234567", nil
		},
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	defer srv.Close()
	h := srv.Handler()

	// Bind mail connection.
	if rec := testJSONReq(t, h, http.MethodPost, "/api/connections/mail/select", testOwnerToken, map[string]any{
		"account": "acct-mail-9", "label": "Work Mail", "origin": "https://mail.example.test",
	}); rec.Code != http.StatusOK {
		t.Fatalf("select mail = %d %s", rec.Code, rec.Body.String())
	}

	act := policy.Action{
		TaskID:         "task-send-http",
		Workspace:      "work",
		Revision:       1,
		Operation:      "send",
		Connection:     "mail",
		Account:        "acct-mail-9",
		Generation:     1,
		Origin:         "https://mail.example.test",
		Target:         "thread-1",
		Recipient:      "alice@example.test",
		Attachments:    []string{"sha256:deck-v1"},
		Payload:        "Please review attached deck",
		Classification: "public",
		Owner:          "owner",
		Effect:         true,
	}

	// Propose returns approvalRequired + digest.
	propRec := testJSONReq(t, h, http.MethodPost, "/api/actions/propose", testOwnerToken, act)
	if propRec.Code != http.StatusOK {
		t.Fatalf("propose = %d %s", propRec.Code, propRec.Body.String())
	}
	var prop struct {
		Decision policy.Decision `json:"decision"`
		Digest   string          `json:"digest"`
	}
	_ = json.Unmarshal(propRec.Body.Bytes(), &prop)
	if prop.Decision != policy.ApprovalRequired || prop.Digest == "" {
		t.Fatalf("propose = %+v", prop)
	}

	// Approve exact digest.
	if rec := testJSONReq(t, h, http.MethodPost, "/api/actions/approve", testOwnerToken, map[string]any{
		"digest": prop.Digest, "ttl_seconds": 600,
	}); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body.String())
	}

	// Mutating recipient voids approval (403, zero dispatch).
	badRecip := act
	badRecip.Recipient = "eve@attacker.test"
	if rec := testJSONReq(t, h, http.MethodPost, "/api/actions/execute", testOwnerToken, map[string]any{
		"intent_id": "http-send-bad-recip", "action": badRecip,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("changed recipient execute = %d, want 403", rec.Code)
	}

	// Mutating attachment voids approval (403, zero dispatch).
	badAtt := act
	badAtt.Attachments = []string{"sha256:deck-v1", "sha256:secret-file"}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/actions/execute", testOwnerToken, map[string]any{
		"intent_id": "http-send-bad-att", "action": badAtt,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("changed attachment execute = %d, want 403", rec.Code)
	}
	if dispatches.Load() != 0 {
		t.Fatalf("dispatches after mutated attempts = %d, want 0", dispatches.Load())
	}

	// Execute exact action -> transport error leaves pending outbox ("Delivery unconfirmed") & consumes approval!
	exec1 := testJSONReq(t, h, http.MethodPost, "/api/actions/execute", testOwnerToken, map[string]any{
		"intent_id": "http-send-1", "action": act,
	})
	if exec1.Code != http.StatusConflict || !strings.Contains(exec1.Body.String(), policy.DisplayStatusUnconfirmed) {
		t.Fatalf("unconfirmed execute = %d %s", exec1.Code, exec1.Body.String())
	}
	if dispatches.Load() != 1 {
		t.Fatalf("dispatches = %d, want 1", dispatches.Load())
	}

	// Retrying execute MUST NOT resend; Activity view MUST expose "Delivery unconfirmed"!
	failNext.Store(false)
	exec2 := testJSONReq(t, h, http.MethodPost, "/api/actions/execute", testOwnerToken, map[string]any{
		"intent_id": "http-send-1", "action": act,
	})
	if exec2.Code != http.StatusConflict || dispatches.Load() != 1 {
		t.Fatalf("replay execute = %d dispatches=%d, want 409 and 1 dispatch", exec2.Code, dispatches.Load())
	}

	actRec := testJSONReq(t, h, http.MethodGet, "/api/activity", testOwnerToken, nil)
	if actRec.Code != http.StatusOK || !strings.Contains(actRec.Body.String(), policy.DisplayStatusUnconfirmed) {
		t.Fatalf("GET /api/activity missing Delivery unconfirmed: %d %s", actRec.Code, actRec.Body.String())
	}

	// Empty evidence reconciliation fails closed (409).
	if rec := testJSONReq(t, h, http.MethodPost, "/api/actions/receipts/http-send-1/reconcile", testOwnerToken, map[string]any{
		"outcome": "delivered", "evidence": "",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("empty evidence reconcile = %d, want 409", rec.Code)
	}

	// Provider evidence reconciles cleanly and redacts secrets from outcome!
	recOK := testJSONReq(t, h, http.MethodPost, "/api/actions/receipts/http-send-1/reconcile", testOwnerToken, map[string]any{
		"remote_id": "msg-remote-88",
		"outcome":   "confirmed Bearer " + testOwnerToken + " api_key=sk-secret-abc1234567",
		"evidence":  "smtp-250-queued-id-88",
	})
	if recOK.Code != http.StatusOK {
		t.Fatalf("reconcile with evidence = %d %s", recOK.Code, recOK.Body.String())
	}
	if strings.Contains(recOK.Body.String(), testOwnerToken) || strings.Contains(recOK.Body.String(), "sk-secret-abc1234567") {
		t.Fatalf("reconcile response leaked secret: %s", recOK.Body.String())
	}
	rawDisk, err := os.ReadFile(filepath.Join(dir, "actions.json"))
	if err != nil {
		t.Fatalf("read actions.json: %v", err)
	}
	if strings.Contains(string(rawDisk), testOwnerToken) || strings.Contains(string(rawDisk), "sk-secret-abc1234567") {
		t.Fatalf("actions.json leaked secret on disk")
	}

	// Verify fresh typed grant executes cleanly and redacts secrets from HTTP response.
	if rec := testJSONReq(t, h, http.MethodPost, "/api/policy/grants", testOwnerToken, map[string]any{
		"id": "routine-team", "workspace": "work", "connection": "mail", "account": "acct-mail-9",
		"generation": 1, "operation": "routine_message", "target": "team-room",
		"allowed_recipients": []string{"alice@example.test"}, "ttl_seconds": 3600,
	}); rec.Code != http.StatusCreated {
		t.Fatalf("create typed grant = %d %s", rec.Code, rec.Body.String())
	}
	routineAct := policy.Action{
		Workspace: "work", Revision: 1, Operation: "routine_message",
		Connection: "mail", Account: "acct-mail-9", Generation: 1,
		Origin: "https://mail.example.test",
		Target: "team-room", Recipient: "alice@example.test", Payload: "Standup notes", Owner: "owner",
	}
	execRoutine := testJSONReq(t, h, http.MethodPost, "/api/actions/execute", testOwnerToken, map[string]any{
		"intent_id": "routine-1", "action": routineAct,
	})
	if execRoutine.Code != http.StatusOK {
		t.Fatalf("routine execute = %d %s", execRoutine.Code, execRoutine.Body.String())
	}
	if strings.Contains(execRoutine.Body.String(), testOwnerToken) || strings.Contains(execRoutine.Body.String(), "sk-secret-abc1234567") {
		t.Fatalf("routine receipt leaked secret: %s", execRoutine.Body.String())
	}
}
