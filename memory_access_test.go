package main

import (
	"testing"
	"time"
)

func TestMemoryOwnerBoundary(t *testing.T) {
	st, err := openStore(testPrivateDir(t), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s, err := newServer(st, ServerConfig{OwnerToken: testOwnerToken, DeviceToken: testDeviceToken})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, path := range []string{"/api/memory?workspace=personal", "/api/memory/example/delete"} {
		for _, token := range []string{"", testDeviceToken} {
			for _, method := range []string{"GET", "POST"} {
				r := testJSONReq(t, s.Handler(), method, path, token, nil)
				if r.Code != 401 || r.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("%s %s: %d", method, path, r.Code)
				}
			}
		}
	}
	if r := testJSONReq(t, s.Handler(), "GET", "/api/memory?workspace=personal", testOwnerToken, nil); r.Code != 200 {
		t.Fatalf("owner lookup: %d", r.Code)
	}
}
