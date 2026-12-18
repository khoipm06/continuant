package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Minimal deterministic CBOR encoder helpers for constructing real WebAuthn test fixtures.
func testCBORHeader(major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)}
	case n < 256:
		return []byte{m | 24, byte(n)}
	case n < 65536:
		b := make([]byte, 3)
		b[0] = m | 25
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b
	default:
		b := make([]byte, 5)
		b[0] = m | 26
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		return b
	}
}

func testCBORInt(v int64) []byte {
	if v >= 0 {
		return testCBORHeader(0, uint64(v))
	}
	return testCBORHeader(1, uint64(-1-v))
}

func testCBORBytes(b []byte) []byte {
	return append(testCBORHeader(2, uint64(len(b))), b...)
}

func testCBORText(s string) []byte {
	return append(testCBORHeader(3, uint64(len(s))), []byte(s)...)
}

func testBuildCOSEES256(pub *ecdsa.PublicKey) []byte {
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	pub.X.FillBytes(xb)
	pub.Y.FillBytes(yb)
	var out bytes.Buffer
	out.Write(testCBORHeader(5, 5)) // map of 5 items
	out.Write(testCBORInt(1))
	out.Write(testCBORInt(2)) // kty: EC2
	out.Write(testCBORInt(3))
	out.Write(testCBORInt(pkAlgES256)) // alg: ES256 (-7)
	out.Write(testCBORInt(-1))
	out.Write(testCBORInt(1)) // crv: P-256
	out.Write(testCBORInt(-2))
	out.Write(testCBORBytes(xb))
	out.Write(testCBORInt(-3))
	out.Write(testCBORBytes(yb))
	return out.Bytes()
}

func testBuildCOSERS256(pub *rsa.PublicKey) []byte {
	eb := big.NewInt(int64(pub.E)).Bytes()
	var out bytes.Buffer
	out.Write(testCBORHeader(5, 4)) // map of 4 items
	out.Write(testCBORInt(1))
	out.Write(testCBORInt(3)) // kty: RSA
	out.Write(testCBORInt(3))
	out.Write(testCBORInt(pkAlgRS256)) // alg: RS256 (-257)
	out.Write(testCBORInt(-1))
	out.Write(testCBORBytes(pub.N.Bytes()))
	out.Write(testCBORInt(-2))
	out.Write(testCBORBytes(eb))
	return out.Bytes()
}

func testBuildAttestationObject(rpID string, flags byte, signCount uint32, credID, coseKey []byte) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	_ = binary.Write(&authData, binary.BigEndian, signCount)
	authData.Write(make([]byte, 16)) // zero AAGUID
	_ = binary.Write(&authData, binary.BigEndian, uint16(len(credID)))
	authData.Write(credID)
	authData.Write(coseKey)

	var att bytes.Buffer
	att.Write(testCBORHeader(5, 3)) // {fmt, attStmt, authData}
	att.Write(testCBORText("fmt"))
	att.Write(testCBORText("none"))
	att.Write(testCBORText("attStmt"))
	att.Write(testCBORHeader(5, 0))
	att.Write(testCBORText("authData"))
	att.Write(testCBORBytes(authData.Bytes()))
	return att.Bytes()
}

func testBuildAssertionAuthData(rpID string, flags byte, signCount uint32) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	_ = binary.Write(&authData, binary.BigEndian, signCount)
	return authData.Bytes()
}

func testSignES256(t *testing.T, priv *ecdsa.PrivateKey, authData, clientDataJSON []byte) []byte {
	t.Helper()
	ch := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte(nil), authData...), ch[:]...)
	h := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, h[:])
	if err != nil {
		t.Fatalf("ecdsa.SignASN1: %v", err)
	}
	return sig
}

func testSignRS256(t *testing.T, priv *rsa.PrivateKey, authData, clientDataJSON []byte) []byte {
	t.Helper()
	ch := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte(nil), authData...), ch[:]...)
	h := sha256.Sum256(signed)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	return sig
}

func testReqWithOrigin(t *testing.T, h http.Handler, method, path, origin, token string, cookies []*http.Cookie, csrf string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, "https://agent.example.test"+path, &buf)
	req.Host = "agent.example.test"
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if csrf != "" {
		req.Header.Set(pkCSRFHeaderName, csrf)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestPasskeyES256RegistrationLoginSessionCSRFCloneAndRevocation(t *testing.T) {
	dir := testPrivateDir(t)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	st1, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	srv1, err := newServer(st1, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		RPID:        "agent.example.test",
		RPOrigins:   []string{"https://agent.example.test"},
		Now:         clock,
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	h1 := srv1.Handler()

	// Unauthenticated and device-token registration attempts are rejected (401 + no-store).
	for _, tok := range []string{"", testDeviceToken} {
		rec := testReqWithOrigin(t, h1, http.MethodPost, "/api/auth/passkey/register/options", "https://agent.example.test", tok, nil, "", map[string]string{"label": "bad"})
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unauth register options (%q) = %d cc=%q", tok, rec.Code, rec.Header().Get("Cache-Control"))
		}
	}

	// Owner begins ES256 registration.
	optRec := testReqWithOrigin(t, h1, http.MethodPost, "/api/auth/passkey/register/options", "https://agent.example.test", testOwnerToken, nil, "", map[string]string{"label": "Primary Key"})
	if optRec.Code != http.StatusOK {
		t.Fatalf("register options = %d %s", optRec.Code, optRec.Body.String())
	}
	var regOpts struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
	}
	if err := json.Unmarshal(optRec.Body.Bytes(), &regOpts); err != nil || regOpts.Challenge == "" || regOpts.RP.ID != "agent.example.test" {
		t.Fatalf("unexpected regOpts: %+v err=%v", regOpts, err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	credID := []byte("cred-es256-owner-01")
	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)
	attObj := testBuildAttestationObject("agent.example.test", pkFlagUserPresent|pkFlagUserVerified|pkFlagAttestedCredData, 1, credID, testBuildCOSEES256(&priv.PublicKey))
	clientDataReg, _ := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": regOpts.Challenge,
		"origin":    "https://agent.example.test",
	})

	finRec := testReqWithOrigin(t, h1, http.MethodPost, "/api/auth/passkey/register/finish", "https://agent.example.test", testOwnerToken, nil, "", map[string]any{
		"id":                credIDB64,
		"label":             "Primary Key",
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientDataReg),
		"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
	})
	if finRec.Code != http.StatusCreated {
		t.Fatalf("register finish = %d %s", finRec.Code, finRec.Body.String())
	}

	// Replaying the same registration challenge must fail (401).
	replayReg := testReqWithOrigin(t, h1, http.MethodPost, "/api/auth/passkey/register/finish", "https://agent.example.test", testOwnerToken, nil, "", map[string]any{
		"id":                credIDB64,
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientDataReg),
		"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
	})
	if replayReg.Code != http.StatusUnauthorized {
		t.Fatalf("replayed register challenge = %d, want 401", replayReg.Code)
	}

	// Login options -> wrong origin rejected, wrong signature rejected, valid ES256 signature succeeds.
	loginOptRec := testReqWithOrigin(t, h1, http.MethodPost, "/api/auth/passkey/login/options", "https://agent.example.test", "", nil, "", nil)
	if loginOptRec.Code != http.StatusOK {
		t.Fatalf("login options = %d %s", loginOptRec.Code, loginOptRec.Body.String())
	}
	var loginOpts struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(loginOptRec.Body.Bytes(), &loginOpts)

	authData2 := testBuildAssertionAuthData("agent.example.test", pkFlagUserPresent|pkFlagUserVerified, 2)
	badOriginCD, _ := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": loginOpts.Challenge,
		"origin":    "https://evil.example.test",
	})
	badOriginSig := testSignES256(t, priv, authData2, badOriginCD)
	if rec := testReqWithOrigin(t, h1, http.MethodPost, "/api/auth/passkey/login/finish", "https://agent.example.test", "", nil, "", map[string]any{
		"id":                credIDB64,
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(badOriginCD),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData2),
		"signature":         base64.RawURLEncoding.EncodeToString(badOriginSig),
	}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad origin login = %d, want 401", rec.Code)
	}

	// Obtain fresh login challenge and sign validly.
	loginOptRec2 := testReqWithOrigin(t, h1, http.MethodPost, "/api/auth/passkey/login/options", "https://agent.example.test", "", nil, "", nil)
	_ = json.Unmarshal(loginOptRec2.Body.Bytes(), &loginOpts)
	clientDataLogin, _ := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": loginOpts.Challenge,
		"origin":    "https://agent.example.test",
	})
	sig2 := testSignES256(t, priv, authData2, clientDataLogin)
	loginFinRec := testReqWithOrigin(t, h1, http.MethodPost, "/api/auth/passkey/login/finish", "https://agent.example.test", "", nil, "", map[string]any{
		"id":                credIDB64,
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientDataLogin),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData2),
		"signature":         base64.RawURLEncoding.EncodeToString(sig2),
	})
	if loginFinRec.Code != http.StatusOK {
		t.Fatalf("valid ES256 login = %d %s", loginFinRec.Code, loginFinRec.Body.String())
	}
	var loginResp struct {
		Authenticated bool   `json:"authenticated"`
		Method        string `json:"method"`
		CSRFToken     string `json:"csrf_token"`
	}
	_ = json.Unmarshal(loginFinRec.Body.Bytes(), &loginResp)
	cookies := loginFinRec.Result().Cookies()
	if !loginResp.Authenticated || loginResp.Method != "passkey" || loginResp.CSRFToken == "" || len(cookies) == 0 {
		t.Fatalf("unexpected login response: %+v cookies=%d", loginResp, len(cookies))
	}
	if !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie security flags missing: %+v", cookies[0])
	}

	// Passkey cookie authenticates GET /api/activity cleanly.
	if rec := testReqWithOrigin(t, h1, http.MethodGet, "/api/activity", "https://agent.example.test", "", cookies, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/activity with passkey cookie = %d %s", rec.Code, rec.Body.String())
	}
	// Cookie POST WITHOUT X-Continuant-CSRF is rejected (CSRF protection!).
	if rec := testReqWithOrigin(t, h1, http.MethodPost, "/api/activity/stop-all", "https://agent.example.test", "", cookies, "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST without CSRF = %d, want 401", rec.Code)
	}
	// Cookie POST WITH valid X-Continuant-CSRF succeeds!
	if rec := testReqWithOrigin(t, h1, http.MethodPost, "/api/activity/stop-all", "https://agent.example.test", "", cookies, loginResp.CSRFToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("POST with CSRF = %d %s", rec.Code, rec.Body.String())
	}

	// SignCount regression (clone detection: signCount=2 <= stored 2) MUST be rejected!
	loginOptRec3 := testReqWithOrigin(t, h1, http.MethodPost, "/api/auth/passkey/login/options", "https://agent.example.test", "", nil, "", nil)
	_ = json.Unmarshal(loginOptRec3.Body.Bytes(), &loginOpts)
	cdClone, _ := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": loginOpts.Challenge,
		"origin":    "https://agent.example.test",
	})
	authDataRegress := testBuildAssertionAuthData("agent.example.test", pkFlagUserPresent|pkFlagUserVerified, 2)
	sigClone := testSignES256(t, priv, authDataRegress, cdClone)
	if rec := testReqWithOrigin(t, h1, http.MethodPost, "/api/auth/passkey/login/finish", "https://agent.example.test", "", nil, "", map[string]any{
		"id":                credIDB64,
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cdClone),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authDataRegress),
		"signature":         base64.RawURLEncoding.EncodeToString(sigClone),
	}); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "counter") {
		t.Fatalf("clone signCount login = %d %s, want 401 counter regression", rec.Code, rec.Body.String())
	}

	// Restart server: credential and active session persist across restart.
	srv1.Close()
	_ = st1.Close()

	st2, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("openStore 2: %v", err)
	}
	defer st2.Close()
	srv2, err := newServer(st2, ServerConfig{
		OwnerToken: testOwnerToken,
		RPID:       "agent.example.test",
		RPOrigins:  []string{"https://agent.example.test"},
		Now:        clock,
	})
	if err != nil {
		t.Fatalf("newServer 2: %v", err)
	}
	defer srv2.Close()
	h2 := srv2.Handler()

	if rec := testReqWithOrigin(t, h2, http.MethodGet, "/api/activity", "https://agent.example.test", "", cookies, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/activity after restart = %d %s", rec.Code, rec.Body.String())
	}

	// Revoking the passkey immediately invalidates the existing session cookie!
	if rec := testReqWithOrigin(t, h2, http.MethodPost, "/api/auth/passkeys/"+credIDB64+"/revoke", "https://agent.example.test", testOwnerToken, nil, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("revoke passkey = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testReqWithOrigin(t, h2, http.MethodGet, "/api/activity", "https://agent.example.test", "", cookies, "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/activity after passkey revoke = %d, want 401", rec.Code)
	}
}

func TestPasskeyRS256AndSyncedZeroSignCount(t *testing.T) {
	st, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer st.Close()
	srv, err := newServer(st, ServerConfig{
		OwnerToken: testOwnerToken,
		RPID:       "agent.example.test",
		RPOrigins:  []string{"https://agent.example.test"},
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	defer srv.Close()
	h := srv.Handler()

	optRec := testReqWithOrigin(t, h, http.MethodPost, "/api/auth/passkey/register/options", "https://agent.example.test", testOwnerToken, nil, "", map[string]string{"label": "Synced RSA Key"})
	var regOpts struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(optRec.Body.Bytes(), &regOpts)

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	credID := []byte("cred-rs256-synced-00")
	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)
	attObj := testBuildAttestationObject("agent.example.test", pkFlagUserPresent|pkFlagUserVerified|pkFlagAttestedCredData, 0, credID, testBuildCOSERS256(&rsaPriv.PublicKey))
	cdReg, _ := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": regOpts.Challenge,
		"origin":    "https://agent.example.test",
	})
	if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/auth/passkey/register/finish", "https://agent.example.test", testOwnerToken, nil, "", map[string]any{
		"id":                credIDB64,
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cdReg),
		"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
	}); rec.Code != http.StatusCreated {
		t.Fatalf("RS256 register = %d %s", rec.Code, rec.Body.String())
	}

	// Synced passkeys send signCount=0 across repeated logins; both must succeed.
	for i := range 2 {
		lOpt := testReqWithOrigin(t, h, http.MethodPost, "/api/auth/passkey/login/options", "https://agent.example.test", "", nil, "", nil)
		var opts struct {
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(lOpt.Body.Bytes(), &opts)
		cd, _ := json.Marshal(map[string]any{
			"type":      "webauthn.get",
			"challenge": opts.Challenge,
			"origin":    "https://agent.example.test",
		})
		ad := testBuildAssertionAuthData("agent.example.test", pkFlagUserPresent|pkFlagUserVerified, 0)
		sig := testSignRS256(t, rsaPriv, ad, cd)
		if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/auth/passkey/login/finish", "https://agent.example.test", "", nil, "", map[string]any{
			"id":                credIDB64,
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(ad),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		}); rec.Code != http.StatusOK {
			t.Fatalf("RS256 login %d = %d %s", i, rec.Code, rec.Body.String())
		}
	}
}

func TestPasskeyUnifiedAuthorityAcrossAuthAndControls(t *testing.T) {
	dir := testPrivateDir(t)
	now := time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	st, err := openStore(dir, clock)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer st.Close()
	srv, err := newServer(st, ServerConfig{
		OwnerToken: testOwnerToken,
		RPID:       "agent.example.test",
		RPOrigins:  []string{"https://agent.example.test"},
		Now:        clock,
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	defer srv.Close()
	h := srv.Handler()
	origin := "https://agent.example.test"

	// 1. Register passkey #1 via /api/auth/passkey/* (passkeys.json).
	optRec := testReqWithOrigin(t, h, http.MethodPost, "/api/auth/passkey/register/options", origin, testOwnerToken, nil, "", map[string]string{"label": "Unified Key 1"})
	if optRec.Code != http.StatusOK {
		t.Fatalf("register options = %d %s", optRec.Code, optRec.Body.String())
	}
	var regOpts struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(optRec.Body.Bytes(), &regOpts)
	priv1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cred1 := []byte("cred-unified-01")
	cred1B64 := base64.RawURLEncoding.EncodeToString(cred1)
	attObj1 := testBuildAttestationObject("agent.example.test", pkFlagUserPresent|pkFlagUserVerified|pkFlagAttestedCredData, 1, cred1, testBuildCOSEES256(&priv1.PublicKey))
	cdReg1, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": regOpts.Challenge, "origin": origin})
	if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/auth/passkey/register/finish", origin, testOwnerToken, nil, "", map[string]any{
		"id": cred1B64, "label": "Unified Key 1",
		"clientDataJSON": base64.RawURLEncoding.EncodeToString(cdReg1), "attestationObject": base64.RawURLEncoding.EncodeToString(attObj1),
	}); rec.Code != http.StatusCreated {
		t.Fatalf("register finish = %d %s", rec.Code, rec.Body.String())
	}

	// 2. /api/controls/state MUST immediately reflect passkey_required=true and list the credential!
	stRec := testReqWithOrigin(t, h, http.MethodGet, "/api/controls/state", origin, testOwnerToken, nil, "", nil)
	if stRec.Code != http.StatusOK {
		t.Fatalf("controls state = %d %s", stRec.Code, stRec.Body.String())
	}
	var ctrlState controlsStateResponse
	_ = json.Unmarshal(stRec.Body.Bytes(), &ctrlState)
	if !ctrlState.PasskeyRequired || len(ctrlState.Passkeys) != 1 || ctrlState.Passkeys[0].ID != cred1B64 {
		t.Fatalf("controls state did not unify with ownerPasskeyManager: %+v", ctrlState)
	}

	// 3. Register target connection and attempt takeover start + raw-opt-in WITHOUT passkey assertion -> MUST fail 403!
	regTgt := testReqWithOrigin(t, h, http.MethodPost, "/api/controls/connections/register", origin, testOwnerToken, nil, "", map[string]any{
		"connection_id": "browser", "provider_account": "acct-1", "label": "Chrome", "kind": "browser",
	})
	if regTgt.Code != http.StatusCreated {
		t.Fatalf("register target = %d %s", regTgt.Code, regTgt.Body.String())
	}
	var tgt controlTarget
	_ = json.Unmarshal(regTgt.Body.Bytes(), &tgt)
	if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/controls/takeover", origin, testOwnerToken, nil, "", map[string]any{
		"action": "select_target", "target_id": tgt.ID, "generation": tgt.Generation,
	}); rec.Code != http.StatusOK {
		t.Fatalf("select target = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/controls/takeover", origin, testOwnerToken, nil, "", map[string]any{
		"action": "start", "target_id": tgt.ID, "generation": tgt.Generation, "confirm": true,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("takeover start without passkey assertion = %d, want 403", rec.Code)
	}
	mSessRec := testReqWithOrigin(t, h, http.MethodPost, "/api/media/sessions", origin, testOwnerToken, nil, "", map[string]any{"thread_id": "t1"})
	var mSess mediaSessionRecord
	_ = json.Unmarshal(mSessRec.Body.Bytes(), &mSess)
	if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/media/sessions/"+mSess.ID+"/raw-opt-in", origin, testOwnerToken, nil, "", map[string]any{
		"enabled": true, "confirm": true, "reason": "test",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("raw-opt-in without passkey assertion = %d, want 403", rec.Code)
	}

	// Helper to run assertion against /api/controls/passkeys/assert/* using priv1.
	signCount := uint32(1)
	assertControls := func(purpose string) string {
		signCount++
		ao := testReqWithOrigin(t, h, http.MethodPost, "/api/controls/passkeys/assert/options", origin, testOwnerToken, nil, "", map[string]string{"purpose": purpose})
		if ao.Code != http.StatusOK {
			t.Fatalf("assert options (%s) = %d %s", purpose, ao.Code, ao.Body.String())
		}
		var opts struct {
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(ao.Body.Bytes(), &opts)
		cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": opts.Challenge, "origin": origin})
		ad := testBuildAssertionAuthData("agent.example.test", pkFlagUserPresent|pkFlagUserVerified, signCount)
		sig := testSignES256(t, priv1, ad, cd)
		ver := testReqWithOrigin(t, h, http.MethodPost, "/api/controls/passkeys/assert/verify", origin, testOwnerToken, nil, "", map[string]string{
			"id": cred1B64, "client_data_json": base64.RawURLEncoding.EncodeToString(cd),
			"authenticator_data": base64.RawURLEncoding.EncodeToString(ad), "signature": base64.RawURLEncoding.EncodeToString(sig),
		})
		if ver.Code != http.StatusOK {
			t.Fatalf("assert verify (%s) = %d %s", purpose, ver.Code, ver.Body.String())
		}
		var resp struct {
			AssertionID string `json:"assertion_id"`
		}
		_ = json.Unmarshal(ver.Body.Bytes(), &resp)
		return resp.AssertionID
	}

	// Purpose-binding: a "verify" assertion MUST NOT unlock "takeover" or "raw_media"!
	verifyAID := assertControls("verify")
	if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/controls/takeover", origin, testOwnerToken, nil, "", map[string]any{
		"action": "start", "target_id": tgt.ID, "generation": tgt.Generation, "confirm": true, "assertion_id": verifyAID,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("verify assertion accepted for takeover = %d, want 403", rec.Code)
	}
	if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/media/sessions/"+mSess.ID+"/raw-opt-in", origin, testOwnerToken, nil, "", map[string]any{
		"enabled": true, "confirm": true, "reason": "test", "assertion_id": verifyAID,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("verify assertion accepted for raw_media = %d, want 403", rec.Code)
	}

	// Exact "takeover" assertion unlocks takeover!
	takeoverAID := assertControls("takeover")
	if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/controls/takeover", origin, testOwnerToken, nil, "", map[string]any{
		"action": "start", "target_id": tgt.ID, "generation": tgt.Generation, "confirm": true, "assertion_id": takeoverAID,
	}); rec.Code != http.StatusOK {
		t.Fatalf("takeover start with takeover assertion = %d %s", rec.Code, rec.Body.String())
	}

	// 4. Sign in via /api/auth/passkey/login/* to get a session cookie + CSRF token.
	signCount++
	lOpt := testReqWithOrigin(t, h, http.MethodPost, "/api/auth/passkey/login/options", origin, "", nil, "", nil)
	var lo struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(lOpt.Body.Bytes(), &lo)
	cdL, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": lo.Challenge, "origin": origin})
	adL := testBuildAssertionAuthData("agent.example.test", pkFlagUserPresent|pkFlagUserVerified, signCount)
	sigL := testSignES256(t, priv1, adL, cdL)
	lFin := testReqWithOrigin(t, h, http.MethodPost, "/api/auth/passkey/login/finish", origin, "", nil, "", map[string]string{
		"id": cred1B64, "clientDataJSON": base64.RawURLEncoding.EncodeToString(cdL),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(adL), "signature": base64.RawURLEncoding.EncodeToString(sigL),
	})
	if lFin.Code != http.StatusOK {
		t.Fatalf("login finish = %d %s", lFin.Code, lFin.Body.String())
	}
	var lResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(lFin.Body.Bytes(), &lResp)
	cookies1 := lFin.Result().Cookies()

	// Verify POST /api/activity/sessions/{id}/attach enforces CSRF under passkey cookie auth.
	actCreate := testReqWithOrigin(t, h, http.MethodPost, "/api/activity/sessions", origin, "", cookies1, lResp.CSRFToken, map[string]any{
		"kind": "desktop", "connection": "desktop", "account": "acct-1", "generation": 1,
		"target_id": "desk-1", "target_label": "Desk", "remote_input_allowed": true, "attach_control": false,
	})
	if actCreate.Code != http.StatusCreated {
		t.Fatalf("create activity session with passkey cookie+CSRF = %d %s", actCreate.Code, actCreate.Body.String())
	}
	var actS actSession
	_ = json.Unmarshal(actCreate.Body.Bytes(), &actS)
	if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/activity/sessions/"+actS.ID+"/attach", origin, "", cookies1, "", map[string]any{}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /attach without CSRF = %d, want 401", rec.Code)
	}
	if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/activity/sessions/"+actS.ID+"/attach", origin, "", cookies1, lResp.CSRFToken, map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("POST /attach with CSRF = %d %s", rec.Code, rec.Body.String())
	}

	// Obtain a pending "raw_media" assertion, then revoke via /api/controls/passkeys/{id}/revoke!
	pendingRawAID := assertControls("raw_media")
	if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/controls/passkeys/"+cred1B64+"/revoke", origin, testOwnerToken, nil, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("controls revoke passkey = %d %s", rec.Code, rec.Body.String())
	}
	// Active passkey session cookie MUST immediately fail with 401!
	if rec := testReqWithOrigin(t, h, http.MethodGet, "/api/activity", origin, "", cookies1, "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("cookie session survived /api/controls/passkeys revoke: %d", rec.Code)
	}
	// /api/auth/passkeys MUST show cred1 revoked!
	pkList := testReqWithOrigin(t, h, http.MethodGet, "/api/auth/passkeys", origin, testOwnerToken, nil, "", nil)
	if !strings.Contains(pkList.Body.String(), `"revoked":true`) {
		t.Fatalf("/api/auth/passkeys did not reflect controls revoke: %s", pkList.Body.String())
	}

	// 5. Register passkey #2 via /api/controls/passkeys/register/* and verify revoking via /api/auth/passkeys/{id}/revoke revokes both + purges assertions!
	cOpt := testReqWithOrigin(t, h, http.MethodPost, "/api/controls/passkeys/register/options", origin, testOwnerToken, nil, "", map[string]string{"label": "Unified Key 2"})
	var cRegOpts struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(cOpt.Body.Bytes(), &cRegOpts)
	priv2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cred2 := []byte("cred-unified-02")
	cred2B64 := base64.RawURLEncoding.EncodeToString(cred2)
	attObj2 := testBuildAttestationObject("agent.example.test", pkFlagUserPresent|pkFlagUserVerified|pkFlagAttestedCredData, 1, cred2, testBuildCOSEES256(&priv2.PublicKey))
	cdReg2, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": cRegOpts.Challenge, "origin": origin})
	if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/controls/passkeys/register/verify", origin, testOwnerToken, nil, "", map[string]any{
		"id": cred2B64, "label": "Unified Key 2",
		"client_data_json": base64.RawURLEncoding.EncodeToString(cdReg2), "attestation_object": base64.RawURLEncoding.EncodeToString(attObj2),
	}); rec.Code != http.StatusCreated {
		t.Fatalf("controls register verify = %d %s", rec.Code, rec.Body.String())
	}
	// Old pendingRawAID from revoked cred1 MUST be rejected (even with cred2 now active)!
	if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/media/sessions/"+mSess.ID+"/raw-opt-in", origin, testOwnerToken, nil, "", map[string]any{
		"enabled": true, "confirm": true, "reason": "stale", "assertion_id": pendingRawAID,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("pending assertion from revoked passkey accepted = %d, want 403", rec.Code)
	}
	// Revoke cred2 via /api/auth/passkeys/{id}/revoke -> /api/controls/state MUST show passkey_required=false!
	if rec := testReqWithOrigin(t, h, http.MethodPost, "/api/auth/passkeys/"+cred2B64+"/revoke", origin, testOwnerToken, nil, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("auth revoke cred2 = %d %s", rec.Code, rec.Body.String())
	}
	stRec2 := testReqWithOrigin(t, h, http.MethodGet, "/api/controls/state", origin, testOwnerToken, nil, "", nil)
	var ctrlState2 controlsStateResponse
	_ = json.Unmarshal(stRec2.Body.Bytes(), &ctrlState2)
	if ctrlState2.PasskeyRequired {
		t.Fatalf("controls state still shows passkey_required=true after /api/auth/passkeys revoke: %+v", ctrlState2)
	}
}

func TestPasskeyTrustProxyHeadersOriginRPIDAndCBORHardening(t *testing.T) {
	// 1. Default TrustProxyHeaders: false ignores spoofed X-Forwarded-Proto and enforces host+https when RPOrigins is empty.
	dir := testPrivateDir(t)
	st, err := openStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := newServer(st, ServerConfig{
		OwnerToken:        testOwnerToken,
		TrustProxyHeaders: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()

	// Non-loopback HTTP origin with empty RPOrigins MUST fail closed even if Host matches!
	reqHTTPNonLoop := httptest.NewRequest(http.MethodPost, "http://agent.example.test/api/auth/passkey/register/options", strings.NewReader(`{"label":"k"}`))
	reqHTTPNonLoop.Host = "agent.example.test"
	reqHTTPNonLoop.Header.Set("Origin", "http://agent.example.test")
	reqHTTPNonLoop.Header.Set("Authorization", "Bearer "+testOwnerToken)
	reqHTTPNonLoop.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, reqHTTPNonLoop)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("non-loopback http origin = %d, want 401", rec.Code)
	}

	// Mismatched host origin with empty RPOrigins MUST fail closed!
	reqHostMismatch := httptest.NewRequest(http.MethodPost, "https://agent.example.test/api/auth/passkey/register/options", strings.NewReader(`{"label":"k"}`))
	reqHostMismatch.Host = "agent.example.test"
	reqHostMismatch.TLS = &tls.ConnectionState{}
	reqHostMismatch.Header.Set("Origin", "https://evil.example.test")
	reqHostMismatch.Header.Set("Authorization", "Bearer "+testOwnerToken)
	reqHostMismatch.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqHostMismatch)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("mismatched host origin = %d, want 401", rec.Code)
	}

	// Spoofed X-Forwarded-Proto: https on plain HTTP loopback does NOT set Secure cookie flag when TrustProxyHeaders=false!
	reqLoop := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/auth/passkey/register/options", strings.NewReader(`{"label":"loop"}`))
	reqLoop.Host = "127.0.0.1:8080"
	reqLoop.Header.Set("Origin", "http://127.0.0.1:8080")
	reqLoop.Header.Set("X-Forwarded-Proto", "https")
	reqLoop.Header.Set("Authorization", "Bearer "+testOwnerToken)
	reqLoop.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqLoop)
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback http origin = %d %s, want 200", rec.Code, rec.Body.String())
	}
	var loopOpts struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &loopOpts)

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credID := []byte("cred-loop-01")
	credB64 := base64.RawURLEncoding.EncodeToString(credID)

	// Trailing garbage bytes after COSE key in attestationObject MUST be rejected!
	coseWithTrailing := append(testBuildCOSEES256(&priv.PublicKey), 0x00, 0x01)
	badAtt := testBuildAttestationObject("127.0.0.1", pkFlagUserPresent|pkFlagUserVerified|pkFlagAttestedCredData, 1, credID, coseWithTrailing)
	cdBad, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": loopOpts.Challenge, "origin": "http://127.0.0.1:8080"})
	badReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/auth/passkey/register/finish", strings.NewReader(
		`{"id":"`+credB64+`","clientDataJSON":"`+base64.RawURLEncoding.EncodeToString(cdBad)+`","attestationObject":"`+base64.RawURLEncoding.EncodeToString(badAtt)+`"}`))
	badReq.Host = "127.0.0.1:8080"
	badReq.Header.Set("Origin", "http://127.0.0.1:8080")
	badReq.Header.Set("Authorization", "Bearer "+testOwnerToken)
	badReq.Header.Set("Content-Type", "application/json")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("trailing CBOR bytes in COSE key = %d %s, want 400", badRec.Code, badRec.Body.String())
	}

	// CBOR uint64 > math.MaxInt64 MUST be rejected cleanly without overflow!
	overflowCBOR := []byte{0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	if _, err := pkDecodeCBORValue(overflowCBOR); err == nil {
		t.Fatal("expected pkDecodeCBORValue to reject uint64 > math.MaxInt64")
	}

	// Valid registration + login on HTTP loopback with spoofed X-Forwarded-Proto: https -> cookie MUST have Secure=false!
	rec2 := httptest.NewRecorder()
	reqLoop2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/auth/passkey/register/options", strings.NewReader(`{"label":"loop"}`))
	reqLoop2.Host = "127.0.0.1:8080"
	reqLoop2.Header.Set("Origin", "http://127.0.0.1:8080")
	reqLoop2.Header.Set("Authorization", "Bearer "+testOwnerToken)
	reqLoop2.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec2, reqLoop2)
	_ = json.Unmarshal(rec2.Body.Bytes(), &loopOpts)
	goodAtt := testBuildAttestationObject("127.0.0.1", pkFlagUserPresent|pkFlagUserVerified|pkFlagAttestedCredData, 1, credID, testBuildCOSEES256(&priv.PublicKey))
	cdGood, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": loopOpts.Challenge, "origin": "http://127.0.0.1:8080"})
	finReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/auth/passkey/register/finish", strings.NewReader(
		`{"id":"`+credB64+`","clientDataJSON":"`+base64.RawURLEncoding.EncodeToString(cdGood)+`","attestationObject":"`+base64.RawURLEncoding.EncodeToString(goodAtt)+`"}`))
	finReq.Host = "127.0.0.1:8080"
	finReq.Header.Set("Origin", "http://127.0.0.1:8080")
	finReq.Header.Set("Authorization", "Bearer "+testOwnerToken)
	finReq.Header.Set("Content-Type", "application/json")
	finRec := httptest.NewRecorder()
	h.ServeHTTP(finRec, finReq)
	if finRec.Code != http.StatusCreated {
		t.Fatalf("valid loopback register = %d %s", finRec.Code, finRec.Body.String())
	}

	lOptReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/auth/passkey/login/options", nil)
	lOptReq.Host = "127.0.0.1:8080"
	lOptReq.Header.Set("Origin", "http://127.0.0.1:8080")
	lOptRec := httptest.NewRecorder()
	h.ServeHTTP(lOptRec, lOptReq)
	var lo struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(lOptRec.Body.Bytes(), &lo)
	cdL, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": lo.Challenge, "origin": "http://127.0.0.1:8080"})
	adL := testBuildAssertionAuthData("127.0.0.1", pkFlagUserPresent|pkFlagUserVerified, 2)
	sigL := testSignES256(t, priv, adL, cdL)
	lFinReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/auth/passkey/login/finish", strings.NewReader(
		`{"id":"`+credB64+`","clientDataJSON":"`+base64.RawURLEncoding.EncodeToString(cdL)+`","authenticatorData":"`+base64.RawURLEncoding.EncodeToString(adL)+`","signature":"`+base64.RawURLEncoding.EncodeToString(sigL)+`"}`))
	lFinReq.Host = "127.0.0.1:8080"
	lFinReq.Header.Set("Origin", "http://127.0.0.1:8080")
	lFinReq.Header.Set("X-Forwarded-Proto", "https")
	lFinReq.Header.Set("Content-Type", "application/json")
	lFinRec := httptest.NewRecorder()
	h.ServeHTTP(lFinRec, lFinReq)
	if lFinRec.Code != http.StatusOK {
		t.Fatalf("loopback login = %d %s", lFinRec.Code, lFinRec.Body.String())
	}
	if cs := lFinRec.Result().Cookies(); len(cs) == 0 || cs[0].Secure {
		t.Fatalf("spoofed X-Forwarded-Proto set Secure cookie when TrustProxyHeaders=false: %+v", cs)
	}

	// 2. Stored RPID verification: credential registered under RPID="127.0.0.1" MUST NOT log in under RPID="other.example.test"!
	srv.Close()
	_ = st.Close()
	stOther, err := openStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stOther.Close()
	srvOther, err := newServer(stOther, ServerConfig{
		OwnerToken:        testOwnerToken,
		RPID:              "other.example.test",
		RPOrigins:         []string{"https://other.example.test"},
		TrustProxyHeaders: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvOther.Close()
	// Login options for different RPID returns 404 (no active passkeys for other.example.test).
	otherOpt := testReqWithOrigin(t, srvOther.Handler(), http.MethodPost, "/api/auth/passkey/login/options", "https://other.example.test", "", nil, "", nil)
	if otherOpt.Code != http.StatusNotFound {
		t.Fatalf("login options under mismatched RPID = %d %s, want 404", otherOpt.Code, otherOpt.Body.String())
	}
}
