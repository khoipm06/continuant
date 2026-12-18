// Package social provides native feed adapters, isolated social readers, platform capability checks,
// anti-hijack DM enforcement, and moderated scoped reply intents.
package social

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/khoipm06/continuant/research"
)

const (
	maxFeedItems = 50
)

var (
	ErrUnsupportedPlatform = errors.New("unsupported social platform")
	ErrRSSHubDisabled      = errors.New("rsshub fallback is disabled or platform is not allowlisted")
	ErrInvalidFeed         = errors.New("invalid or unsupported feed format")
)

// PlatformCapability documents actual ingestion/access capabilities for one platform.
type PlatformCapability struct {
	Platform          string `json:"platform"`
	NativeFeedSupport bool   `json:"native_feed_support"`
	NativeFeedFormat  string `json:"native_feed_format,omitempty"`
	RSSHubEligible    bool   `json:"rsshub_eligible"`
	RequiresAPIRights bool   `json:"requires_api_rights"`
	Notes             string `json:"notes"`
}

// RSSHubConfig configures an optional, opt-in RSSHub bridge for allowed platforms.
// Disabled by default per research.md ("Native feeds then RSSHub where allowed").
type RSSHubConfig struct {
	Enabled          bool     `json:"enabled"`
	BaseURL          string   `json:"base_url,omitempty"`
	AllowedPlatforms []string `json:"allowed_platforms,omitempty"`
}

// FeedResult holds isolated observations extracted from a feed URL.
type FeedResult struct {
	Platform     string                 `json:"platform"`
	FeedURL      string                 `json:"feed_url"`
	Format       string                 `json:"format"` // rss, atom, jsonfeed
	Title        string                 `json:"title"`
	Adapter      string                 `json:"adapter"` // native_feed, rsshub
	Observations []research.Observation `json:"observations"`
}

// Platform catalog derived from research.md (native feeds first; API-gated social platforms).
var platformCatalog = map[string]PlatformCapability{
	"rss": {
		Platform: "rss", NativeFeedSupport: true, NativeFeedFormat: "rss2",
		Notes: "Standard RSS 2.0 native syndication feed.",
	},
	"atom": {
		Platform: "atom", NativeFeedSupport: true, NativeFeedFormat: "atom1",
		Notes: "Standard Atom 1.0 native syndication feed.",
	},
	"jsonfeed": {
		Platform: "jsonfeed", NativeFeedSupport: true, NativeFeedFormat: "jsonfeed1.1",
		Notes: "Standard JSON Feed 1.0/1.1 native feed.",
	},
	"youtube": {
		Platform: "youtube", NativeFeedSupport: true, NativeFeedFormat: "atom1",
		Notes: "Supports native YouTube channel Atom feeds (/feeds/videos.xml?channel_id=...).",
	},
	"reddit": {
		Platform: "reddit", NativeFeedSupport: true, NativeFeedFormat: "atom1", RSSHubEligible: true,
		Notes: "Supports native subreddit RSS/Atom feeds where publicly accessible; private saves/messages require API rights.",
	},
	"forum": {
		Platform: "forum", NativeFeedSupport: true, NativeFeedFormat: "rss2/atom1", RSSHubEligible: true,
		Notes: "Supports native Discourse/forum RSS and Atom feeds.",
	},
	"facebook": {
		Platform: "facebook", NativeFeedSupport: false, RSSHubEligible: true, RequiresAPIRights: true,
		Notes: "Requires explicit per-account API rights or allowed RSSHub bridge; never scrapes private sessions.",
	},
	"instagram": {
		Platform: "instagram", NativeFeedSupport: false, RSSHubEligible: true, RequiresAPIRights: true,
		Notes: "Requires explicit per-account API rights or allowed RSSHub bridge; never scrapes private sessions.",
	},
	"x": {
		Platform: "x", NativeFeedSupport: false, RSSHubEligible: true, RequiresAPIRights: true,
		Notes: "Requires explicit per-account API rights or allowed RSSHub bridge.",
	},
	"tiktok": {
		Platform: "tiktok", NativeFeedSupport: false, RSSHubEligible: true, RequiresAPIRights: true,
		Notes: "Requires explicit per-account API rights or allowed RSSHub bridge.",
	},
	"linkedin": {
		Platform: "linkedin", NativeFeedSupport: false, RequiresAPIRights: true,
		Notes: "Requires explicit per-account API rights; no native public feed.",
	},
	"threads": {
		Platform: "threads", NativeFeedSupport: false, RSSHubEligible: true, RequiresAPIRights: true,
		Notes: "Requires explicit per-account Threads API rights or allowed RSSHub bridge.",
	},
	"messenger": {
		Platform: "messenger", NativeFeedSupport: false, RequiresAPIRights: true,
		Notes: "Messaging platform; requires explicit per-account API rights.",
	},
	"telegram": {
		Platform: "telegram", NativeFeedSupport: false, RSSHubEligible: true, RequiresAPIRights: true,
		Notes: "Public channels may use allowed RSSHub bridge; private groups/DMs require per-account API rights.",
	},
	"discord": {
		Platform: "discord", NativeFeedSupport: false, RequiresAPIRights: true,
		Notes: "Requires explicit per-account/bot API rights; no native feed.",
	},
	"whatsapp": {
		Platform: "whatsapp", NativeFeedSupport: false, RequiresAPIRights: true,
		Notes: "Messaging platform; requires explicit per-account API rights.",
	},
}

// SupportedPlatforms returns all supported social/feed platforms sorted by name.
func SupportedPlatforms() []PlatformCapability {
	out := make([]PlatformCapability, 0, len(platformCatalog))
	for _, cap := range platformCatalog {
		out = append(out, cap)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Platform < out[j].Platform })
	return out
}

// LookupPlatform returns capability info for a normalized platform name.
func LookupPlatform(name string) (PlatformCapability, bool) {
	cap, ok := platformCatalog[strings.ToLower(strings.TrimSpace(name))]
	return cap, ok
}

// NativeFeedURL builds a native feed URL for platforms with standard native feed endpoints.
func NativeFeedURL(platform, identifier string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(platform))
	id := strings.TrimSpace(identifier)
	if id == "" {
		return "", errors.New("feed identifier is required")
	}
	switch p {
	case "youtube":
		if strings.HasPrefix(strings.ToLower(id), "https://") {
			return id, nil
		}
		if !isSafeHandle(id) {
			return "", errors.New("invalid youtube channel id")
		}
		return "https://www.youtube.com/feeds/videos.xml?channel_id=" + url.QueryEscape(id), nil
	case "reddit":
		if strings.HasPrefix(strings.ToLower(id), "https://") {
			return id, nil
		}
		sub := strings.TrimPrefix(strings.TrimPrefix(id, "/r/"), "r/")
		if !isSafeHandle(sub) {
			return "", errors.New("invalid subreddit name")
		}
		return "https://www.reddit.com/r/" + url.PathEscape(sub) + "/.rss", nil
	case "rss", "atom", "jsonfeed", "forum":
		if !strings.HasPrefix(strings.ToLower(id), "https://") {
			return "", errors.New("feed url must use https")
		}
		return id, nil
	default:
		cap, ok := LookupPlatform(p)
		if !ok {
			return "", fmt.Errorf("%w: %q", ErrUnsupportedPlatform, platform)
		}
		if !cap.NativeFeedSupport {
			return "", fmt.Errorf("%w: platform %q has no native feed and requires per-account API rights", research.ErrAccessUnavailable, p)
		}
		return "", fmt.Errorf("%w: %q", ErrUnsupportedPlatform, platform)
	}
}

// RSSHubFeedURL constructs an opt-in RSSHub URL only when enabled and platform is allowlisted.
func RSSHubFeedURL(cfg RSSHubConfig, platform, route string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(platform))
	cap, ok := LookupPlatform(p)
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrUnsupportedPlatform, platform)
	}
	if !cfg.Enabled || strings.TrimSpace(cfg.BaseURL) == "" || !cap.RSSHubEligible {
		return "", fmt.Errorf("%w: %s", ErrRSSHubDisabled, p)
	}
	allowed := false
	for _, ap := range cfg.AllowedPlatforms {
		if strings.EqualFold(strings.TrimSpace(ap), p) {
			allowed = true
			break
		}
	}
	if !allowed {
		return "", fmt.Errorf("%w: %s not in allowlist", ErrRSSHubDisabled, p)
	}
	cleanRoute := strings.TrimSpace(route)
	if cleanRoute == "" || strings.Contains(cleanRoute, "..") || strings.ContainsAny(cleanRoute, " \r\n\t") {
		return "", errors.New("invalid rsshub route")
	}
	if !strings.HasPrefix(cleanRoute, "/") {
		cleanRoute = "/" + cleanRoute
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	return base + cleanRoute, nil
}

// ParseFeed parses RSS 2.0, Atom 1.0, or JSON Feed 1.1 bytes and isolates every item
// through the provided IsolatedReader.
func ParseFeed(reader *research.IsolatedReader, workspace, platform, feedURL, adapter string, body []byte) (FeedResult, error) {
	if reader == nil {
		reader = research.NewIsolatedReader(nil)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return FeedResult{}, ErrInvalidFeed
	}

	if trimmed[0] == '{' {
		return parseJSONFeed(reader, workspace, platform, feedURL, adapter, trimmed)
	}
	if trimmed[0] == '<' {
		if res, err := parseAtomFeed(reader, workspace, platform, feedURL, adapter, trimmed); err == nil {
			return res, nil
		}
		if res, err := parseRSSFeed(reader, workspace, platform, feedURL, adapter, trimmed); err == nil {
			return res, nil
		}
	}
	return FeedResult{}, ErrInvalidFeed
}

func parseRSSFeed(reader *research.IsolatedReader, workspace, platform, feedURL, adapter string, raw []byte) (FeedResult, error) {
	type rssItem struct {
		Title       string `xml:"title"`
		Link        string `xml:"link"`
		GUID        string `xml:"guid"`
		Description string `xml:"description"`
		Author      string `xml:"author"`
		Creator     string `xml:"creator"`
		PubDate     string `xml:"pubDate"`
	}
	type rssChannel struct {
		Title string    `xml:"title"`
		Items []rssItem `xml:"item"`
	}
	type rssDoc struct {
		XMLName xml.Name   `xml:"rss"`
		Channel rssChannel `xml:"channel"`
	}
	var doc rssDoc
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return FeedResult{}, err
	}
	if doc.XMLName.Local != "rss" {
		return FeedResult{}, ErrInvalidFeed
	}

	obs := make([]research.Observation, 0, min(len(doc.Channel.Items), maxFeedItems))
	seen := map[string]struct{}{}
	for _, it := range doc.Channel.Items {
		if len(obs) >= maxFeedItems {
			break
		}
		link := strings.TrimSpace(it.Link)
		if link == "" {
			link = strings.TrimSpace(it.GUID)
		}
		dedupKey := link + "|" + strings.TrimSpace(it.Title)
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}

		author := strings.TrimSpace(it.Author)
		if author == "" {
			author = strings.TrimSpace(it.Creator)
		}
		rawText := stripFeedHTML(it.Description)
		if rawText == "" {
			rawText = it.Title
		}
		obs = append(obs, reader.IsolateText(research.IsolateInput{
			Workspace:   workspace,
			SourceURL:   link,
			SourceKind:  "feed",
			Title:       it.Title,
			Author:      author,
			RawText:     rawText,
			PublishedAt: parseFeedTime(it.PubDate),
			LinkStatus:  feedLinkStatus(link),
		}))
	}
	return FeedResult{
		Platform:     platform,
		FeedURL:      feedURL,
		Format:       "rss",
		Title:        strings.TrimSpace(doc.Channel.Title),
		Adapter:      adapter,
		Observations: obs,
	}, nil
}

func parseAtomFeed(reader *research.IsolatedReader, workspace, platform, feedURL, adapter string, raw []byte) (FeedResult, error) {
	type atomLink struct {
		Href string `xml:"href,attr"`
		Rel  string `xml:"rel,attr"`
	}
	type atomAuthor struct {
		Name string `xml:"name"`
	}
	type atomMediaGroup struct {
		Description string `xml:"description"`
	}
	type atomEntry struct {
		ID         string         `xml:"id"`
		Title      string         `xml:"title"`
		Links      []atomLink     `xml:"link"`
		Summary    string         `xml:"summary"`
		Content    string         `xml:"content"`
		MediaGroup atomMediaGroup `xml:"group"`
		Author     atomAuthor     `xml:"author"`
		Updated    string         `xml:"updated"`
		Published  string         `xml:"published"`
	}
	type atomFeed struct {
		XMLName xml.Name    `xml:"feed"`
		Title   string      `xml:"title"`
		Entries []atomEntry `xml:"entry"`
	}
	var doc atomFeed
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return FeedResult{}, err
	}
	if doc.XMLName.Local != "feed" {
		return FeedResult{}, ErrInvalidFeed
	}

	obs := make([]research.Observation, 0, min(len(doc.Entries), maxFeedItems))
	seen := map[string]struct{}{}
	for _, entry := range doc.Entries {
		if len(obs) >= maxFeedItems {
			break
		}
		link := ""
		for _, l := range entry.Links {
			if l.Rel == "" || l.Rel == "alternate" {
				link = strings.TrimSpace(l.Href)
				break
			}
		}
		if link == "" && len(entry.Links) > 0 {
			link = strings.TrimSpace(entry.Links[0].Href)
		}
		dedupKey := entry.ID + "|" + link
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}

		body := entry.Content
		if strings.TrimSpace(body) == "" {
			body = entry.Summary
		}
		if strings.TrimSpace(body) == "" {
			body = entry.MediaGroup.Description
		}
		rawText := stripFeedHTML(body)
		if rawText == "" {
			rawText = entry.Title
		}
		ts := entry.Published
		if strings.TrimSpace(ts) == "" {
			ts = entry.Updated
		}
		obs = append(obs, reader.IsolateText(research.IsolateInput{
			Workspace:   workspace,
			SourceURL:   link,
			SourceKind:  "feed",
			Title:       entry.Title,
			Author:      entry.Author.Name,
			RawText:     rawText,
			PublishedAt: parseFeedTime(ts),
			LinkStatus:  feedLinkStatus(link),
		}))
	}
	return FeedResult{
		Platform:     platform,
		FeedURL:      feedURL,
		Format:       "atom",
		Title:        strings.TrimSpace(doc.Title),
		Adapter:      adapter,
		Observations: obs,
	}, nil
}

func parseJSONFeed(reader *research.IsolatedReader, workspace, platform, feedURL, adapter string, raw []byte) (FeedResult, error) {
	type jsonAuthor struct {
		Name string `json:"name"`
	}
	type jsonItem struct {
		ID            string       `json:"id"`
		URL           string       `json:"url"`
		ExternalURL   string       `json:"external_url"`
		Title         string       `json:"title"`
		ContentText   string       `json:"content_text"`
		ContentHTML   string       `json:"content_html"`
		Summary       string       `json:"summary"`
		DatePublished string       `json:"date_published"`
		DateModified  string       `json:"date_modified"`
		Authors       []jsonAuthor `json:"authors"`
		Author        *jsonAuthor  `json:"author"`
	}
	type jsonFeedDoc struct {
		Version string     `json:"version"`
		Title   string     `json:"title"`
		Items   []jsonItem `json:"items"`
	}
	var doc jsonFeedDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return FeedResult{}, err
	}
	if !strings.Contains(strings.ToLower(doc.Version), "jsonfeed.org") && len(doc.Items) == 0 {
		return FeedResult{}, ErrInvalidFeed
	}

	obs := make([]research.Observation, 0, min(len(doc.Items), maxFeedItems))
	seen := map[string]struct{}{}
	for _, it := range doc.Items {
		if len(obs) >= maxFeedItems {
			break
		}
		link := strings.TrimSpace(it.URL)
		if link == "" {
			link = strings.TrimSpace(it.ExternalURL)
		}
		dedupKey := it.ID + "|" + link
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}

		text := strings.TrimSpace(it.ContentText)
		if text == "" {
			text = stripFeedHTML(it.ContentHTML)
		}
		if text == "" {
			text = stripFeedHTML(it.Summary)
		}
		if text == "" {
			text = it.Title
		}
		author := ""
		if len(it.Authors) > 0 {
			author = it.Authors[0].Name
		} else if it.Author != nil {
			author = it.Author.Name
		}
		ts := it.DatePublished
		if strings.TrimSpace(ts) == "" {
			ts = it.DateModified
		}
		obs = append(obs, reader.IsolateText(research.IsolateInput{
			Workspace:   workspace,
			SourceURL:   link,
			SourceKind:  "feed",
			Title:       it.Title,
			Author:      author,
			RawText:     text,
			PublishedAt: parseFeedTime(ts),
			LinkStatus:  feedLinkStatus(link),
		}))
	}
	return FeedResult{
		Platform:     platform,
		FeedURL:      feedURL,
		Format:       "jsonfeed",
		Title:        strings.TrimSpace(doc.Title),
		Adapter:      adapter,
		Observations: obs,
	}, nil
}

func stripFeedHTML(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.ContainsRune(s, '<') {
		return s
	}
	// Delegate HTML isolation cleanly via IsolatedReader.ReadFetched.
	r := research.NewIsolatedReader(nil)
	obs, err := r.ReadFetched("", "feed", research.FetchedResource{
		URL:         "https://feed.invalid/item",
		StatusCode:  200,
		ContentType: "text/html; charset=utf-8",
		Body:        []byte("<html><body>" + s + "</body></html>"),
	})
	if err != nil {
		return s
	}
	return obs.Excerpt
}

func parseFeedTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC3339,
		time.RFC3339Nano,
		time.RFC1123Z,
		time.RFC1123,
		time.RFC822Z,
		time.RFC822,
		"Mon, 2 Jan 2006 15:04:05 -0700",
		"Mon, 2 Jan 2006 15:04:05 MST",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func feedLinkStatus(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil {
		return research.LinkInvalid
	}
	return research.LinkVerified
}

func isSafeHandle(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return !strings.Contains(s, "..")
}
