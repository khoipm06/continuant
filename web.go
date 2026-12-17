package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	webMaxRedirects = 5
	webMaxRawBytes  = 512 * 1024
	webMaxTextBytes = 12 * 1024
	webRequestTime  = 20 * time.Second
	webDialTime     = 10 * time.Second
	webHeaderTime   = 10 * time.Second
	webMaxURLBytes  = 2048
	webUserAgent    = "continuant/1.0"
	webAcceptHeader = "text/html, application/xhtml+xml, text/plain, application/json, application/xml;q=0.9, */*;q=0.1"
)

var webNonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 shared address space / CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved / broadcast
	netip.MustParsePrefix("::/96"),           // deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 NAT64 well-known
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 NAT64 local-use
	netip.MustParsePrefix("100::/64"),        // RFC 6666 discard-only
	netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 documentation
	netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4
	netip.MustParsePrefix("fec0::/10"),       // deprecated site-local
}

type webFetcher struct {
	lookupIP    func(ctx context.Context, host string) ([]net.IPAddr, error)
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	tlsConfig   *tls.Config
}

func fetchPage(ctx context.Context, raw string) (string, error) {
	return (&webFetcher{}).fetch(ctx, raw)
}

func (f *webFetcher) fetch(ctx context.Context, raw string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	parsed, err := validatePublicHTTPSURL(raw)
	if err != nil {
		return "", err
	}

	tlsCfg := f.tlsConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	transport := &http.Transport{
		Proxy:                 nil, // Never bypass IP checks via environment proxies.
		DialContext:           f.safeDialContext,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: webHeaderTime,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   webRequestTime,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= webMaxRedirects {
				return fmt.Errorf("too many redirects (limit %d)", webMaxRedirects)
			}
			target, err := validatePublicHTTPSURL(req.URL.String())
			if err != nil {
				return fmt.Errorf("blocked redirect: %w", err)
			}
			if !webSameOrigin(parsed, target) {
				return errors.New("blocked cross-origin redirect")
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return "", fmt.Errorf("build fetch request: %w", err)
	}
	req.Header.Set("User-Agent", webUserAgent)
	req.Header.Set("Accept", webAcceptHeader)

	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("fetch page: %w", ctx.Err())
		}
		return "", fmt.Errorf("fetch page: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("fetch page failed with HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, webMaxRawBytes))
	if err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("read page body: %w", ctx.Err())
		}
		return "", fmt.Errorf("read page body: %w", err)
	}

	isHTML, ok := webAllowedContentType(resp.Header.Get("Content-Type"), body)
	if !ok {
		return "", errors.New("unsupported content type")
	}

	var text string
	if isHTML {
		text = webExtractHTMLText(string(body))
	} else {
		text = webNormalizeText(string(body))
	}
	return webTruncateUTF8(text, webMaxTextBytes), nil
}

func (f *webFetcher) safeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid dial address: %w", err)
	}
	if err := webValidatePort(port); err != nil {
		return nil, err
	}

	dial := f.dialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: webDialTime, KeepAlive: -1}).DialContext
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		unmapped := ip.Unmap()
		if !isPublicAddr(unmapped) {
			return nil, errors.New("blocked non-public ip address")
		}
		return dial(ctx, network, net.JoinHostPort(unmapped.String(), port))
	}

	if err := webValidateHostname(host); err != nil {
		return nil, err
	}

	lookup := f.lookupIP
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	resolved, err := lookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve host: %w", err)
	}
	if len(resolved) == 0 {
		return nil, errors.New("host resolved to no ip addresses")
	}

	validIPs := make([]netip.Addr, 0, len(resolved))
	for _, r := range resolved {
		if r.Zone != "" {
			return nil, errors.New("blocked scoped ip address")
		}
		ip, ok := netip.AddrFromSlice(r.IP)
		if !ok {
			return nil, errors.New("invalid resolved ip address")
		}
		unmapped := ip.Unmap()
		if !isPublicAddr(unmapped) {
			return nil, errors.New("host resolved to non-public ip address")
		}
		validIPs = append(validIPs, unmapped)
	}

	var lastErr error
	for _, ip := range validIPs {
		conn, dialErr := dial(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

func validatePublicHTTPSURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("url is required")
	}
	if len(trimmed) > webMaxURLBytes {
		return nil, errors.New("url exceeds maximum length")
	}
	if webHasControlChar(trimmed) {
		return nil, errors.New("url contains control characters")
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return nil, errors.New("url scheme must be https")
	}
	if parsed.Opaque != "" {
		return nil, errors.New("opaque url is not allowed")
	}
	if parsed.User != nil {
		return nil, errors.New("url credentials are not allowed")
	}

	host := parsed.Hostname()
	if host == "" {
		return nil, errors.New("url host is required")
	}
	if port := parsed.Port(); port != "" {
		if err := webValidatePort(port); err != nil {
			return nil, err
		}
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		if !isPublicAddr(ip) {
			return nil, errors.New("non-public ip url is not allowed")
		}
		return parsed, nil
	}
	if err := webValidateHostname(host); err != nil {
		return nil, err
	}
	return parsed, nil
}

func webSameResource(goalRaw, targetRaw string) bool {
	gu, err := validatePublicHTTPSURL(goalRaw)
	if err != nil {
		return false
	}
	tu, err := validatePublicHTTPSURL(targetRaw)
	if err != nil {
		return false
	}
	if !webSameOrigin(gu, tu) {
		return false
	}
	gPath := gu.EscapedPath()
	if gPath == "" {
		gPath = "/"
	}
	tPath := tu.EscapedPath()
	if tPath == "" {
		tPath = "/"
	}
	if gPath != tPath {
		return false
	}
	if gu.RawQuery != tu.RawQuery {
		return false
	}
	// A fragment is never sent with an HTTP request.
	return gu.ForceQuery == tu.ForceQuery
}

func webSameOrigin(a, b *url.URL) bool {
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	if webHTTPSPort(a) != webHTTPSPort(b) {
		return false
	}
	hostA, hostB := a.Hostname(), b.Hostname()
	if ipA, errA := netip.ParseAddr(hostA); errA == nil {
		ipB, errB := netip.ParseAddr(hostB)
		return errB == nil && ipA.Unmap() == ipB.Unmap()
	}
	return strings.EqualFold(hostA, hostB)
}

func webHTTPSPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return "443"
}

func webValidatePort(port string) error {
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return errors.New("invalid url port")
	}
	return nil
}

func webHasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func webValidateHostname(host string) error {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if norm == "" {
		return errors.New("url host is required")
	}
	if norm == "localhost" ||
		strings.HasSuffix(norm, ".localhost") ||
		strings.HasSuffix(norm, ".local") ||
		strings.HasSuffix(norm, ".internal") {
		return errors.New("local hostname is not allowed")
	}
	if !strings.Contains(norm, ".") {
		return errors.New("single-label hostname is not allowed")
	}

	labels := strings.Split(norm, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("invalid hostname")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return errors.New("invalid hostname")
			}
		}
	}

	// Reject non-canonical numeric/hex IPv4 forms such as 127.1, 0177.0.0.1, or 0x7f.0.0.1.
	if webIsNumericOrHexLabel(labels[len(labels)-1]) {
		return errors.New("non-canonical numeric host is not allowed")
	}
	return nil
}

func webIsNumericOrHexLabel(label string) bool {
	if label == "" {
		return false
	}
	if strings.HasPrefix(label, "0x") && len(label) > 2 {
		return strings.Trim(label[2:], "0123456789abcdef") == ""
	}
	return strings.Trim(label, "0123456789") == ""
}

func isPublicAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() ||
		addr.IsPrivate() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	for _, p := range webNonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func webAllowedContentType(header string, body []byte) (isHTML bool, ok bool) {
	raw := strings.TrimSpace(header)
	if raw == "" {
		if len(body) == 0 {
			return false, true
		}
		raw = http.DetectContentType(body)
	}
	mediaType, _, err := mime.ParseMediaType(raw)
	if err != nil {
		return false, false
	}
	mediaType = strings.ToLower(mediaType)
	switch {
	case mediaType == "text/html" || mediaType == "application/xhtml+xml":
		return true, true
	case strings.HasPrefix(mediaType, "text/"),
		mediaType == "application/json",
		mediaType == "application/xml",
		strings.HasSuffix(mediaType, "+json"),
		strings.HasSuffix(mediaType, "+xml"):
		return false, true
	default:
		return false, false
	}
}

func webExtractHTMLText(raw string) string {
	var out strings.Builder
	out.Grow(min(len(raw), webMaxTextBytes*2))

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
		if nameStart >= n || !webIsASCIIAlpha(raw[nameStart]) {
			i++
			continue
		}

		nameEnd := nameStart
		for nameEnd < n && (webIsASCIIAlphaNum(raw[nameEnd]) || raw[nameEnd] == '-' || raw[nameEnd] == ':') {
			nameEnd++
		}
		tagName := strings.ToLower(raw[nameStart:nameEnd])

		tagEnd, selfClosing := webScanTagEnd(raw, nameEnd)
		if tagEnd < 0 {
			flush(i)
			textStart = n
			break
		}

		flush(i)
		i = tagEnd + 1
		if !isClosing && !selfClosing && webIsSkipContentTag(tagName) {
			i = webSkipUntilClosingTag(raw, i, tagName)
			out.WriteByte('\n')
		} else if webIsBlockTag(tagName) {
			out.WriteByte('\n')
		}
		textStart = i
	}

	flush(n)
	return webNormalizeText(out.String())
}

func webScanTagEnd(s string, pos int) (end int, selfClosing bool) {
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

func webSkipUntilClosingTag(s string, pos int, tagName string) int {
	n, tagLen := len(s), len(tagName)
	for i := pos; i < n; i++ {
		if s[i] != '<' || i+2+tagLen > n || s[i+1] != '/' {
			continue
		}
		if !strings.EqualFold(s[i+2:i+2+tagLen], tagName) {
			continue
		}
		after := i + 2 + tagLen
		if after < n && (webIsASCIIAlphaNum(s[after]) || s[after] == '-' || s[after] == ':') {
			continue
		}
		gt := strings.IndexByte(s[after:], '>')
		if gt < 0 {
			return n
		}
		return after + gt + 1
	}
	return n
}

func webIsSkipContentTag(tag string) bool {
	switch tag {
	case "script", "style", "noscript", "svg", "template":
		return true
	default:
		return false
	}
}

func webIsBlockTag(tag string) bool {
	switch tag {
	case "p", "div", "br", "li", "tr", "td", "th",
		"h1", "h2", "h3", "h4", "h5", "h6",
		"section", "article", "header", "footer", "main", "nav", "aside",
		"blockquote", "pre", "hr", "dt", "dd", "title", "table", "ul", "ol",
		"figure", "figcaption":
		return true
	default:
		return false
	}
}

func webIsASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func webIsASCIIAlphaNum(b byte) bool {
	return webIsASCIIAlpha(b) || (b >= '0' && b <= '9')
}

func webNormalizeText(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\x00", "", "\u00a0", " ").Replace(s)

	rawLines := strings.Split(s, "\n")
	lines := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		if fields := strings.Fields(line); len(fields) > 0 {
			lines = append(lines, strings.Join(fields, " "))
		}
	}
	return strings.Join(lines, "\n")
}

func webTruncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimSpace(s[:cut])
}
