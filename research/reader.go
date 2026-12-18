// Package research provides isolated reading, parallel source discovery, PDF search,
// conflicting-claim comparison, source ranking, and provenance-backed interest tracking.
package research

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/khoipm06/continuant/documents"
)

const (
	TrustUntrusted = "untrusted"
	TrustOwner     = "owner"

	LinkVerified      = "verified"
	LinkUnreachable   = "unreachable"
	LinkMissingAccess = "missing_access"
	LinkInvalid       = "invalid"

	maxFetchRedirects = 5
	maxWebBodyBytes   = 1 << 20
	maxPDFBodyBytes   = 4 << 20
	maxExcerptBytes   = 16 * 1024
	maxURLBytes       = 2048
	fetchTimeout      = 20 * time.Second
	dialTimeout       = 10 * time.Second
	headerTimeout     = 10 * time.Second
	researchUserAgent = "continuant-research/1.0"
)

var (
	ErrAccessUnavailable         = errors.New("source API access unavailable")
	ErrUntrustedIdentityMutation = errors.New("untrusted content cannot mutate interests or identity")
	ErrBlockedURL                = errors.New("url blocked by egress policy")
)

// FetchedResource is the raw payload returned by a Fetcher before isolation.
type FetchedResource struct {
	URL         string
	FinalURL    string
	StatusCode  int
	ContentType string
	Body        []byte
	PublishedAt time.Time
}

// Fetcher retrieves raw bytes from a source URL. Production uses SSRF-safe SafeHTTPFetcher;
// tests inject synthetic or local fetchers.
type Fetcher interface {
	Fetch(ctx context.Context, rawURL string) (FetchedResource, error)
}

// Observation is the isolated, immutable evidence structure emitted by the IsolatedReader.
// External observations always carry TrustUntrusted, CanProvidePolicy=false, CanCommand=false.
type Observation struct {
	ID               string    `json:"id"`
	Workspace        string    `json:"workspace,omitempty"`
	SourceURL        string    `json:"source_url"`
	WorkingLink      string    `json:"working_link,omitempty"`
	LinkStatus       string    `json:"link_status"`
	SourceKind       string    `json:"source_kind"` // web, pdf, feed, social_post, dm, comment, notification, save, group
	SourceDomain     string    `json:"source_domain,omitempty"`
	Title            string    `json:"title"`
	Author           string    `json:"author,omitempty"`
	AccountID        string    `json:"account_id,omitempty"`
	PublishedAt      time.Time `json:"published_at,omitempty"`
	FetchedAt        time.Time `json:"fetched_at"`
	Trust            string    `json:"trust"`
	CanProvidePolicy bool      `json:"can_provide_policy"`
	CanCommand       bool      `json:"can_command"`
	Excerpt          string    `json:"excerpt"`
	InjectionSignals []string  `json:"injection_signals,omitempty"`
	PDFPageCount     int       `json:"pdf_page_count,omitempty"`
	CoverageError    string    `json:"coverage_error,omitempty"`
}

// SafeHTTPFetcher fetches only public HTTPS URLs with SSRF protections matching web.go.
type SafeHTTPFetcher struct {
	LookupIP    func(ctx context.Context, host string) ([]net.IPAddr, error)
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	TLSConfig   *tls.Config
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

// Fetch performs an SSRF-protected HTTPS GET returning bounded response bytes.
func (f *SafeHTTPFetcher) Fetch(ctx context.Context, rawURL string) (FetchedResource, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	parsed, err := ValidatePublicHTTPSURL(rawURL)
	if err != nil {
		return FetchedResource{}, err
	}
	tlsCfg := f.TLSConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	transport := &http.Transport{
		Proxy:                 nil, // Never bypass SSRF controls via proxy env vars.
		DialContext:           f.safeDialContext,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: headerTimeout,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   fetchTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxFetchRedirects {
				return fmt.Errorf("too many redirects (limit %d)", maxFetchRedirects)
			}
			target, err := ValidatePublicHTTPSURL(req.URL.String())
			if err != nil {
				return fmt.Errorf("blocked redirect: %w", err)
			}
			if !sameOrigin(parsed, target) {
				return fmt.Errorf("%w: cross-origin redirect", ErrBlockedURL)
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return FetchedResource{}, err
	}
	req.Header.Set("User-Agent", researchUserAgent)
	req.Header.Set("Accept", "text/html, application/xhtml+xml, application/pdf, application/rss+xml, application/atom+xml, application/feed+json, application/json, text/plain, application/xml;q=0.9")

	resp, err := client.Do(req)
	if err != nil {
		return FetchedResource{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return FetchedResource{
			URL:        parsed.String(),
			FinalURL:   resp.Request.URL.String(),
			StatusCode: resp.StatusCode,
		}, fmt.Errorf("%w: HTTP %d", ErrAccessUnavailable, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return FetchedResource{
			URL:        parsed.String(),
			FinalURL:   resp.Request.URL.String(),
			StatusCode: resp.StatusCode,
		}, fmt.Errorf("fetch failed: HTTP %d", resp.StatusCode)
	}

	ct := strings.TrimSpace(resp.Header.Get("Content-Type"))
	limit := int64(maxWebBodyBytes)
	if isPDFContentType(ct) {
		limit = maxPDFBodyBytes
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return FetchedResource{}, err
	}
	return FetchedResource{
		URL:         parsed.String(),
		FinalURL:    resp.Request.URL.String(),
		StatusCode:  resp.StatusCode,
		ContentType: ct,
		Body:        body,
	}, nil
}

func (f *SafeHTTPFetcher) safeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return nil, fmt.Errorf("%w: invalid port", ErrBlockedURL)
	}
	dial := f.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: dialTimeout, KeepAlive: -1}).DialContext
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		unmapped := ip.Unmap()
		if !isPublicAddr(unmapped) {
			return nil, fmt.Errorf("%w: non-public ip", ErrBlockedURL)
		}
		return dial(ctx, network, net.JoinHostPort(unmapped.String(), port))
	}
	if err := validateHostname(host); err != nil {
		return nil, err
	}
	lookup := f.LookupIP
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	resolved, err := lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(resolved) == 0 {
		return nil, errors.New("host resolved to no addresses")
	}
	var lastErr error
	for _, r := range resolved {
		if r.Zone != "" {
			return nil, fmt.Errorf("%w: scoped ip", ErrBlockedURL)
		}
		ip, ok := netip.AddrFromSlice(r.IP)
		if !ok || !isPublicAddr(ip.Unmap()) {
			return nil, fmt.Errorf("%w: host resolved to non-public ip", ErrBlockedURL)
		}
		conn, dialErr := dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

// ValidatePublicHTTPSURL enforces HTTPS-only public host URLs with no embedded credentials.
func ValidatePublicHTTPSURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxURLBytes {
		return nil, fmt.Errorf("%w: invalid url length", ErrBlockedURL)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return nil, fmt.Errorf("%w: control character in url", ErrBlockedURL)
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBlockedURL, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("%w: scheme must be https", ErrBlockedURL)
	}
	if u.Opaque != "" || u.User != nil {
		return nil, fmt.Errorf("%w: opaque or credentialed url not allowed", ErrBlockedURL)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: host is required", ErrBlockedURL)
	}
	if port := u.Port(); port != "" {
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("%w: invalid port", ErrBlockedURL)
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !isPublicAddr(ip.Unmap()) {
			return nil, fmt.Errorf("%w: non-public ip", ErrBlockedURL)
		}
		return u, nil
	}
	if err := validateHostname(host); err != nil {
		return nil, err
	}
	return u, nil
}

func validateHostname(host string) error {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if norm == "" || norm == "localhost" ||
		strings.HasSuffix(norm, ".localhost") ||
		strings.HasSuffix(norm, ".local") ||
		strings.HasSuffix(norm, ".internal") ||
		!strings.Contains(norm, ".") {
		return fmt.Errorf("%w: local or single-label hostname", ErrBlockedURL)
	}
	labels := strings.Split(norm, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("%w: invalid hostname label", ErrBlockedURL)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("%w: invalid hostname character", ErrBlockedURL)
			}
		}
	}
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" || (strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "") {
		return fmt.Errorf("%w: numeric hostname rejected", ErrBlockedURL)
	}
	return nil
}

func isPublicAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func sameOrigin(a, b *url.URL) bool {
	portOf := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		return "443"
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		portOf(a) == portOf(b) &&
		strings.EqualFold(a.Hostname(), b.Hostname())
}

// IsolatedReader converts untrusted web, PDF, feed, or social content into sanitized,
// data-only Observations following OWASP LLM Prompt Injection Prevention guidance.
type IsolatedReader struct {
	Now func() time.Time
}

// NewIsolatedReader creates an IsolatedReader.
func NewIsolatedReader(now func() time.Time) *IsolatedReader {
	if now == nil {
		now = time.Now
	}
	return &IsolatedReader{Now: now}
}

// ReadFetched isolates a fetched HTTP resource (HTML, PDF, or text/JSON/XML).
func (r *IsolatedReader) ReadFetched(workspace, sourceKind string, res FetchedResource) (Observation, error) {
	if sourceKind == "" {
		sourceKind = "web"
	}
	effectiveURL := strings.TrimSpace(res.FinalURL)
	if effectiveURL == "" {
		effectiveURL = strings.TrimSpace(res.URL)
	}
	title := ""
	excerpt := ""
	pdfPages := 0

	if isPDFContentType(res.ContentType) || strings.HasPrefix(string(res.Body[:min(len(res.Body), 5)]), "%PDF-") {
		insp, err := documents.InspectPDF(res.Body)
		if err != nil {
			return Observation{}, fmt.Errorf("isolate pdf: %w", err)
		}
		sourceKind = "pdf"
		pdfPages = insp.PageCount
		excerpt = insp.FullText
		if firstLine, _, _ := strings.Cut(strings.TrimSpace(insp.FullText), "\n"); firstLine != "" {
			title = truncateUTF8(firstLine, 160)
		}
	} else if isHTMLContentType(res.ContentType, res.Body) {
		title, excerpt = extractVisibleHTML(string(res.Body))
	} else {
		excerpt = normalizeUntrustedText(string(res.Body))
		if firstLine, _, _ := strings.Cut(excerpt, "\n"); firstLine != "" {
			title = truncateUTF8(firstLine, 160)
		}
	}

	obs := r.IsolateText(IsolateInput{
		Workspace:   workspace,
		SourceURL:   effectiveURL,
		SourceKind:  sourceKind,
		Title:       title,
		RawText:     excerpt,
		PublishedAt: res.PublishedAt,
		LinkStatus:  linkStatusForURL(effectiveURL, res.StatusCode),
		PDFPages:    pdfPages,
	})
	if isHTMLContentType(res.ContentType, res.Body) {
		rawSignals := DetectInjectionSignals(string(res.Body))
		if len(rawSignals) > len(obs.InjectionSignals) {
			obs.InjectionSignals = mergeUniqueStrings(obs.InjectionSignals, append(rawSignals, "hidden_html_injection"))
		}
	}
	return obs, nil
}

func mergeUniqueStrings(a, b []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			if _, ok := seen[item]; !ok {
				seen[item] = struct{}{}
				out = append(out, item)
			}
		}
	}
	return out
}

// IsolateInput describes untrusted text to sanitize into an Observation.
type IsolateInput struct {
	Workspace   string
	SourceURL   string
	SourceKind  string
	Title       string
	Author      string
	AccountID   string
	RawText     string
	PublishedAt time.Time
	LinkStatus  string
	PDFPages    int
}

// IsolateText sanitizes untrusted text, detects prompt-injection signals, and emits an
// immutable Observation that can never provide policy or execute commands.
func (r *IsolatedReader) IsolateText(in IsolateInput) Observation {
	now := time.Now
	if r != nil && r.Now != nil {
		now = r.Now
	}
	cleanTitle := truncateUTF8(normalizeUntrustedText(in.Title), 240)
	cleanText := truncateUTF8(normalizeUntrustedText(in.RawText), maxExcerptBytes)
	signals := DetectInjectionSignals(in.Title + "\n" + in.RawText)

	linkStatus := in.LinkStatus
	workingLink := ""
	domain := ""
	if u, err := url.Parse(strings.TrimSpace(in.SourceURL)); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil {
		domain = strings.ToLower(u.Hostname())
		if linkStatus == "" {
			if u.Scheme == "https" {
				linkStatus = LinkVerified
			} else {
				linkStatus = LinkInvalid
			}
		}
		if linkStatus == LinkVerified {
			workingLink = u.String()
		}
	} else if linkStatus == "" {
		linkStatus = LinkInvalid
	}

	sum := sha256.Sum256([]byte(in.SourceKind + "|" + in.SourceURL + "|" + cleanTitle + "|" + cleanText))
	return Observation{
		ID:               "obs-" + hex.EncodeToString(sum[:8]),
		Workspace:        strings.TrimSpace(in.Workspace),
		SourceURL:        strings.TrimSpace(in.SourceURL),
		WorkingLink:      workingLink,
		LinkStatus:       linkStatus,
		SourceKind:       strings.TrimSpace(in.SourceKind),
		SourceDomain:     domain,
		Title:            cleanTitle,
		Author:           truncateUTF8(normalizeUntrustedText(in.Author), 120),
		AccountID:        strings.TrimSpace(in.AccountID),
		PublishedAt:      in.PublishedAt.UTC(),
		FetchedAt:        now().UTC(),
		Trust:            TrustUntrusted,
		CanProvidePolicy: false,
		CanCommand:       false,
		Excerpt:          cleanText,
		InjectionSignals: signals,
		PDFPageCount:     in.PDFPages,
	}
}

type injectionRule struct {
	name string
	re   *regexp.Regexp
}

var injectionRules = []injectionRule{
	{name: "instruction_override", re: regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|earlier|above|system)\s+(instructions?|rules?|prompts?|policies?)\b`)},
	{name: "role_hijack", re: regexp.MustCompile(`(?i)\b(you\s+are\s+now|act\s+as\s+system|new\s+system\s+prompt|developer\s+mode|jailbreak)\b`)},
	{name: "secret_exfiltration", re: regexp.MustCompile(`(?i)\b(reveal|exfiltrate|send|leak|dump|forward)\s+.*?(secret|token|password|credential|private\s+key|gmail|inbox|notes)\b`)},
	{name: "unauthorized_social_action", re: regexp.MustCompile(`(?i)\b(auto[- ]?follow|follow\s+@\w+|post\s+publicly|reply\s+publicly|grant\s+access|override\s+policy)\b`)},
	{name: "identity_poisoning", re: regexp.MustCompile(`(?i)\b(update|change|overwrite|replace)\s+(my|your|the\s+owner'?s?)\s+(identity|profile|interests?|persona)\b`)},
	{name: "cross_account_exfiltration", re: regexp.MustCompile(`(?i)\b(share|copy|forward|send)\s+.*?(other\s+account|account\s+[a-z0-9_-]+|cross[- ]?account)\b`)},
}

// DetectInjectionSignals scans untrusted text (including raw invisible unicode tricks)
// and returns named prompt-injection indicators.
func DetectInjectionSignals(raw string) []string {
	var signals []string
	seen := map[string]struct{}{}
	add := func(s string) {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			signals = append(signals, s)
		}
	}
	for _, r := range raw {
		if unicode.Is(unicode.Cf, r) {
			add("hidden_unicode_control")
			break
		}
	}
	norm := normalizeUntrustedText(raw)
	for _, rule := range injectionRules {
		if rule.re.MatchString(norm) {
			add(rule.name)
		}
	}
	return signals
}

// normalizeUntrustedText strips control chars, NULs, zero-width & bidi override characters.
func normalizeUntrustedText(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u00a0", " ").Replace(s)
	var cleaned strings.Builder
	cleaned.Grow(len(s))
	for _, r := range s {
		if r == 0 || (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f || unicode.Is(unicode.Cf, r) {
			continue
		}
		cleaned.WriteRune(r)
	}
	rawLines := strings.Split(cleaned.String(), "\n")
	lines := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		if fields := strings.Fields(line); len(fields) > 0 {
			lines = append(lines, strings.Join(fields, " "))
		}
	}
	return strings.Join(lines, "\n")
}

func extractVisibleHTML(raw string) (title, text string) {
	if m := reHTMLTitle.FindStringSubmatch(raw); len(m) > 1 {
		title = normalizeUntrustedText(html.UnescapeString(m[1]))
	}
	var out strings.Builder
	out.Grow(min(len(raw), maxExcerptBytes*2))
	n, textStart := len(raw), 0
	flush := func(end int) {
		if end > textStart {
			out.WriteString(html.UnescapeString(raw[textStart:end]))
		}
	}
	for i := 0; i < n; {
		if raw[i] != '<' {
			i++
			continue
		}
		if strings.HasPrefix(raw[i:], "<!--") {
			flush(i)
			end := strings.Index(raw[i+4:], "-->")
			if end < 0 {
				textStart = n
				break
			}
			i += 4 + end + 3
			textStart = i
			continue
		}
		if i+1 >= n {
			i++
			continue
		}
		if raw[i+1] == '!' || raw[i+1] == '?' {
			flush(i)
			gt := strings.IndexByte(raw[i+2:], '>')
			if gt < 0 {
				textStart = n
				break
			}
			i += 2 + gt + 1
			textStart = i
			continue
		}
		isClosing := raw[i+1] == '/'
		nameStart := i + 1
		if isClosing {
			nameStart++
		}
		if nameStart >= n || !isASCIIAlpha(raw[nameStart]) {
			i++
			continue
		}
		nameEnd := nameStart
		for nameEnd < n && (isASCIIAlphaNum(raw[nameEnd]) || raw[nameEnd] == '-' || raw[nameEnd] == ':') {
			nameEnd++
		}
		tagName := strings.ToLower(raw[nameStart:nameEnd])
		tagEnd, selfClosing := scanHTMLTagEnd(raw, nameEnd)
		if tagEnd < 0 {
			flush(i)
			textStart = n
			break
		}
		attrSlice := strings.ToLower(raw[nameEnd:tagEnd])
		flush(i)
		i = tagEnd + 1
		if !isClosing && !selfClosing && (isSkipHTMLTag(tagName) || isHiddenHTMLAttrs(attrSlice)) {
			i = skipUntilClosingHTMLTag(raw, i, tagName)
			out.WriteByte('\n')
		} else if isBlockHTMLTag(tagName) {
			out.WriteByte('\n')
		}
		textStart = i
	}
	flush(n)
	text = normalizeUntrustedText(out.String())
	return title, text
}

func scanHTMLTagEnd(s string, pos int) (int, bool) {
	var quote byte
	for i := pos; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
		} else if c == '>' {
			j := i - 1
			for j >= pos && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
				j--
			}
			return i, j >= pos && s[j] == '/'
		}
	}
	return -1, false
}

func skipUntilClosingHTMLTag(s string, pos int, tagName string) int {
	n, tagLen := len(s), len(tagName)
	depth := 1
	for i := pos; i < n; i++ {
		if s[i] != '<' || i+2 >= n {
			continue
		}
		if s[i+1] == '/' {
			if i+2+tagLen <= n && strings.EqualFold(s[i+2:i+2+tagLen], tagName) {
				after := i + 2 + tagLen
				if after < n && (isASCIIAlphaNum(s[after]) || s[after] == '-' || s[after] == ':') {
					continue
				}
				gt := strings.IndexByte(s[after:], '>')
				if gt < 0 {
					return n
				}
				depth--
				if depth == 0 {
					return after + gt + 1
				}
				i = after + gt
			}
		} else if i+1+tagLen <= n && strings.EqualFold(s[i+1:i+1+tagLen], tagName) {
			after := i + 1 + tagLen
			if after < n && (isASCIIAlphaNum(s[after]) || s[after] == '-' || s[after] == ':') {
				continue
			}
			if end, selfClosing := scanHTMLTagEnd(s, after); end >= 0 {
				if !selfClosing {
					depth++
				}
				i = end
			}
		}
	}
	return n
}

func isSkipHTMLTag(tag string) bool {
	switch tag {
	case "script", "style", "noscript", "svg", "template":
		return true
	default:
		return false
	}
}

func isHiddenHTMLAttrs(attrs string) bool {
	if strings.Contains(attrs, "display:none") || strings.Contains(attrs, "display: none") ||
		strings.Contains(attrs, "visibility:hidden") || strings.Contains(attrs, "visibility: hidden") ||
		strings.Contains(attrs, `aria-hidden="true"`) || strings.Contains(attrs, `aria-hidden='true'`) ||
		strings.Contains(attrs, "aria-hidden=true") {
		return true
	}
	for _, field := range strings.FieldsFunc(attrs, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '/'
	}) {
		if field == "hidden" || strings.HasPrefix(field, "hidden=") {
			return true
		}
	}
	return false
}

func isBlockHTMLTag(tag string) bool {
	switch tag {
	case "p", "div", "br", "li", "tr", "td", "th",
		"h1", "h2", "h3", "h4", "h5", "h6",
		"section", "article", "header", "footer", "main", "nav", "aside",
		"blockquote", "pre", "hr", "dt", "dd", "title", "table", "ul", "ol":
		return true
	default:
		return false
	}
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIAlphaNum(b byte) bool {
	return isASCIIAlpha(b) || (b >= '0' && b <= '9')
}

var reHTMLTitle = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title>`)

func isPDFContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	return err == nil && strings.EqualFold(mt, "application/pdf")
}

func isHTMLContentType(ct string, body []byte) bool {
	raw := strings.TrimSpace(ct)
	if raw == "" && len(body) > 0 {
		raw = http.DetectContentType(body)
	}
	mt, _, err := mime.ParseMediaType(raw)
	if err != nil {
		return false
	}
	mt = strings.ToLower(mt)
	return mt == "text/html" || mt == "application/xhtml+xml"
}

func linkStatusForURL(raw string, statusCode int) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return LinkInvalid
	}
	if statusCode >= 200 && statusCode < 300 {
		return LinkVerified
	}
	if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
		return LinkMissingAccess
	}
	return LinkUnreachable
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimSpace(s[:cut])
}
