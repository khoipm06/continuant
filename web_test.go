package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"
)

func testWebTLSConfig(ts *httptest.Server) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}
}

func testWebFetcherForServer(ts *httptest.Server, resolver map[string][]net.IPAddr, dialCount *atomic.Int32) *webFetcher {
	serverAddr := ts.Listener.Addr().String()
	return &webFetcher{
		lookupIP: func(ctx context.Context, host string) ([]net.IPAddr, error) {
			ips, ok := resolver[strings.ToLower(host)]
			if !ok {
				return nil, errors.New("host not found")
			}
			return ips, nil
		},
		dialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if dialCount != nil {
				dialCount.Add(1)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, serverAddr)
		},
		tlsConfig: testWebTLSConfig(ts),
	}
}

func TestWebValidatePublicHTTPSURL(t *testing.T) {
	valid := []string{
		"https://example.com",
		"https://example.com/releases?page=2#latest",
		"https://EXAMPLE.COM:8443/docs",
		"https://93.184.216.34/status",
		"https://[2606:4700:4700::1111]/",
		"https://xn--bcher-kva.example/doc",
	}
	for _, raw := range valid {
		if _, err := validatePublicHTTPSURL(raw); err != nil {
			t.Errorf("expected valid URL %q, got error: %v", raw, err)
		}
	}

	invalid := []string{
		"",
		"   ",
		"http://example.com",
		"ftp://example.com/file",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"https:example.com/opaque",
		"https://user:pass@example.com/",
		"https://user@example.com/",
		"https://localhost/admin",
		"https://localhost./admin",
		"https://api.localhost/",
		"https://printer.local/",
		"https://service.internal/",
		"https://metadata/computeMetadata",
		"https://intranet/secret",
		"https://127.0.0.1/",
		"https://127.0.0.2:443/",
		"https://10.0.0.1/",
		"https://172.16.0.1/",
		"https://192.168.1.1/",
		"https://169.254.169.254/latest/meta-data/",
		"https://100.64.0.1/",
		"https://0.0.0.0/",
		"https://224.0.0.1/",
		"https://192.0.2.1/",
		"https://255.255.255.255/",
		"https://[::1]/",
		"https://[::]/",
		"https://[::ffff:127.0.0.1]/",
		"https://[::ffff:169.254.169.254]/",
		"https://[fc00::1]/",
		"https://[fd00:ec2::254]/",
		"https://[fe80::1]/",
		"https://[fe80::1%25eth0]/",
		"https://[2001:db8::1]/",
		"https://[2002:7f00:0001::1]/",
		"https://[64:ff9b::127.0.0.1]/",
		"https://127.1/",
		"https://2130706433/",
		"https://0177.0.0.1/",
		"https://0x7f.0.0.1/",
		"https://example.com:0/",
		"https://example.com:70000/",
		"https://example.com/a\nb",
		"https://example.com/" + strings.Repeat("a", webMaxURLBytes),
	}
	for _, raw := range invalid {
		if _, err := validatePublicHTTPSURL(raw); err == nil {
			t.Errorf("expected invalid URL %q to be rejected", raw)
		}
	}
}

func TestWebFetchHTMLAndPlainText(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html>
<html>
<head>
  <title>Project Updates</title>
  <style>body { color: red; } /* <p>hidden style</p> */</style>
  <script>const secret = "<div>hidden script</div>"; if (a < b && c > d) {}</script>
</head>
<body>
  <!-- hidden comment <p>ignored</p> -->
  <h1>Release 2.1</h1>
  <p>Fixed crash &amp; kept &lt;script&gt; literal.</p>
  <a href="https://example.com/more" title="a > b">Details</a>
  <noscript>hidden noscript</noscript>
  <svg><text>hidden svg</text></svg>
</body>
</html>`))
		case "/plain":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("line 1\r\n\r\n  line   2 \x00"))
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"2.1","notes":"stable"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	resolver := map[string][]net.IPAddr{
		"example.com": {{IP: net.ParseIP("93.184.216.34")}},
	}
	f := testWebFetcherForServer(ts, resolver, nil)

	gotHTML, err := f.fetch(context.Background(), "https://example.com/html")
	if err != nil {
		t.Fatalf("fetch HTML failed: %v", err)
	}
	for _, want := range []string{"Project Updates", "Release 2.1", "Fixed crash & kept <script> literal.", "Details"} {
		if !strings.Contains(gotHTML, want) {
			t.Errorf("expected HTML text to contain %q, got:\n%s", want, gotHTML)
		}
	}
	for _, unwanted := range []string{"hidden style", "hidden script", "hidden comment", "hidden noscript", "hidden svg", "a > b"} {
		if strings.Contains(gotHTML, unwanted) {
			t.Errorf("expected HTML text NOT to contain %q, got:\n%s", unwanted, gotHTML)
		}
	}

	gotPlain, err := f.fetch(context.Background(), "https://example.com/plain")
	if err != nil {
		t.Fatalf("fetch plain failed: %v", err)
	}
	if gotPlain != "line 1\nline 2" {
		t.Errorf("unexpected plain text: %q", gotPlain)
	}

	gotJSON, err := f.fetch(context.Background(), "https://example.com/json")
	if err != nil {
		t.Fatalf("fetch JSON failed: %v", err)
	}
	if !strings.Contains(gotJSON, `"version":"2.1"`) {
		t.Errorf("unexpected JSON text: %q", gotJSON)
	}
}

func TestWebFetchBlocksNonPublicDNSBeforeDial(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("should never be reached"))
	}))
	defer ts.Close()

	cases := []struct {
		name string
		ips  []net.IPAddr
	}{
		{"loopback_v4", []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}},
		{"private_10", []net.IPAddr{{IP: net.ParseIP("10.0.0.5")}}},
		{"private_172", []net.IPAddr{{IP: net.ParseIP("172.16.5.4")}}},
		{"private_192", []net.IPAddr{{IP: net.ParseIP("192.168.1.10")}}},
		{"imds_link_local", []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}},
		{"cgnat", []net.IPAddr{{IP: net.ParseIP("100.64.0.1")}}},
		{"loopback_v6", []net.IPAddr{{IP: net.ParseIP("::1")}}},
		{"mapped_v4_loopback", []net.IPAddr{{IP: net.ParseIP("::ffff:127.0.0.1")}}},
		{"unique_local_v6", []net.IPAddr{{IP: net.ParseIP("fd00:ec2::254")}}},
		{"scoped_zone", []net.IPAddr{{IP: net.ParseIP("fe80::1"), Zone: "eth0"}}},
		{"mixed_public_and_private", []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}, {IP: net.ParseIP("127.0.0.1")}}},
		{"empty_dns", nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var dials atomic.Int32
			f := testWebFetcherForServer(ts, map[string][]net.IPAddr{
				"example.com": tc.ips,
			}, &dials)
			if _, err := f.fetch(context.Background(), "https://example.com/"); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if dials.Load() != 0 {
				t.Fatalf("dialContext was called %d times for blocked DNS %s", dials.Load(), tc.name)
			}
		})
	}
}

func TestWebFetchRedirects(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok-redirect":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/ok-same-origin-port":
			http.Redirect(w, r, "https://EXAMPLE.COM:443/final", http.StatusFound)
		case "/final":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("arrived safely"))
		case "/downgrade":
			http.Redirect(w, r, "http://example.com/final", http.StatusFound)
		case "/to-private-ip":
			http.Redirect(w, r, "https://127.0.0.1/secret", http.StatusFound)
		case "/to-localhost":
			http.Redirect(w, r, "https://localhost/secret", http.StatusFound)
		case "/to-creds":
			http.Redirect(w, r, "https://user:pass@example.com/final", http.StatusFound)
		case "/to-rebind":
			http.Redirect(w, r, "https://rebind.example.org/secret", http.StatusFound)
		case "/to-other-public":
			http.Redirect(w, r, "https://other.example.org/final", http.StatusFound)
		case "/to-subdomain":
			http.Redirect(w, r, "https://sub.example.com/final", http.StatusFound)
		case "/to-other-port":
			http.Redirect(w, r, "https://example.com:8443/final", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	resolver := map[string][]net.IPAddr{
		"example.com":        {{IP: net.ParseIP("93.184.216.34")}},
		"other.example.org":  {{IP: net.ParseIP("93.184.216.35")}},
		"sub.example.com":    {{IP: net.ParseIP("93.184.216.36")}},
		"rebind.example.org": {{IP: net.ParseIP("169.254.169.254")}},
	}
	f := testWebFetcherForServer(ts, resolver, nil)

	for _, okPath := range []string{"/ok-redirect", "/ok-same-origin-port"} {
		got, err := f.fetch(context.Background(), "https://example.com"+okPath)
		if err != nil {
			t.Fatalf("expected safe redirect %s to succeed, got: %v", okPath, err)
		}
		if got != "arrived safely" {
			t.Errorf("unexpected redirected content for %s: %q", okPath, got)
		}
	}

	blockedCases := []struct {
		path      string
		wantSub   string
		checkDial bool
	}{
		{"/downgrade", "blocked redirect", true},
		{"/to-private-ip", "blocked redirect", true},
		{"/to-localhost", "blocked redirect", true},
		{"/to-creds", "blocked redirect", true},
		{"/to-rebind", "cross-origin", true},
		{"/to-other-public", "cross-origin", true},
		{"/to-subdomain", "cross-origin", true},
		{"/to-other-port", "cross-origin", true},
		{"/loop", "too many redirects", false},
	}
	for _, tc := range blockedCases {
		t.Run(tc.path, func(t *testing.T) {
			var dials atomic.Int32
			ff := testWebFetcherForServer(ts, resolver, &dials)
			_, err := ff.fetch(context.Background(), "https://example.com"+tc.path)
			if err == nil {
				t.Fatalf("expected redirect %s to be blocked", tc.path)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("redirect %s error = %q, want substring %q", tc.path, err.Error(), tc.wantSub)
			}
			if tc.checkDial && dials.Load() != 1 {
				t.Errorf("redirect %s dialed %d times, want 1 (blocked before dialing target)", tc.path, dials.Load())
			}
		})
	}

	t.Run("same_origin_dns_rebind", func(t *testing.T) {
		var lookups, dials atomic.Int32
		ff := testWebFetcherForServer(ts, resolver, &dials)
		ff.lookupIP = func(ctx context.Context, host string) ([]net.IPAddr, error) {
			if lookups.Add(1) == 1 {
				return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
			}
			return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
		}
		_, err := ff.fetch(context.Background(), "https://example.com/ok-redirect")
		if err == nil {
			t.Fatal("expected same-origin DNS rebind redirect to fail")
		}
		if !strings.Contains(err.Error(), "non-public") {
			t.Errorf("expected non-public IP error, got: %v", err)
		}
		if dials.Load() != 1 {
			t.Errorf("expected 1 dial before DNS rebind block, got %d", dials.Load())
		}
	})
}

func TestWebFetchBoundedAndErrors(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/huge":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			// Multi-byte UTF-8 rune repeated well past webMaxTextBytes and webMaxRawBytes.
			chunk := strings.Repeat("café ", 2048)
			for i := 0; i < 64; i++ {
				_, _ = w.Write([]byte(chunk))
			}
		case "/binary":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte{0x00, 0x01, 0x02, 0xff})
		case "/status500":
			http.Error(w, "internal error", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	resolver := map[string][]net.IPAddr{
		"example.com": {{IP: net.ParseIP("93.184.216.34")}},
	}
	f := testWebFetcherForServer(ts, resolver, nil)

	got, err := f.fetch(context.Background(), "https://example.com/huge")
	if err != nil {
		t.Fatalf("expected bounded fetch of huge page to succeed, got: %v", err)
	}
	if len(got) > webMaxTextBytes {
		t.Errorf("output length %d exceeds max %d", len(got), webMaxTextBytes)
	}
	if !utf8.ValidString(got) {
		t.Errorf("truncated output is not valid UTF-8")
	}
	if len(got) < webMaxTextBytes-16 {
		t.Errorf("expected output near cap %d, got %d bytes", webMaxTextBytes, len(got))
	}

	if _, err := f.fetch(context.Background(), "https://example.com/binary"); err == nil {
		t.Errorf("expected binary content type to be rejected")
	}

	if _, err := f.fetch(context.Background(), "https://example.com/status500"); err == nil {
		t.Errorf("expected HTTP 500 to fail")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.fetch(ctx, "https://example.com/huge"); !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got: %v", err)
	}

	// Verify exported entry point rejects unsafe URL immediately without network.
	if _, err := fetchPage(context.Background(), "http://127.0.0.1/admin"); err == nil {
		t.Errorf("expected fetchPage to reject http loopback URL")
	}
}
