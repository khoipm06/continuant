package social

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/khoipm06/continuant/policy"
	"github.com/khoipm06/continuant/research"
)

const (
	socialStoreLimit      = 16 << 20
	maxStoredObservations = 500
	maxStoredFollows      = 500
	maxStoredReplies      = 500

	StatusActive   = "active"
	StatusRevoked  = "revoked"
	StatusReplaced = "halted_account_replaced"

	OriginOwner         = "owner"
	OriginCorrespondent = "correspondent"
)

var (
	ErrConnectionNotFound         = errors.New("social connection not found")
	ErrConnectionExists           = errors.New("social connection already exists")
	ErrConnectionRevoked          = errors.New("social connection is revoked")
	ErrAccountReplaced            = fmt.Errorf("social account replaced; fresh selection required: %w", policy.ErrStale)
	ErrCorrespondentCannotCommand = errors.New("external correspondent or DM cannot command the assistant")
	ErrAutoFollowBlocked          = errors.New("auto-follow from untrusted content or DM is blocked")
	ErrCrossAccountShareBlocked   = errors.New("cross-account or cross-workspace sharing is blocked")
	ErrModerationBlocked          = errors.New("reply blocked by outbound moderation policy")
	ErrPublicationBlocked         = errors.New("outbound social publication and sends are disabled")
	ErrReplyNotFound              = errors.New("reply intent not found")
	ErrObservationNotFound        = errors.New("social observation not found")
)

// Connection represents one account-isolated social platform binding.
type Connection struct {
	ID                string    `json:"id"`
	Workspace         string    `json:"workspace"`
	Platform          string    `json:"platform"`
	AccountID         string    `json:"account_id"`
	Handle            string    `json:"handle,omitempty"`
	Generation        uint64    `json:"generation"`
	Status            string    `json:"status"`
	APIAccessGranted  bool      `json:"api_access_granted"`
	RoutineRecipients []string  `json:"routine_recipients,omitempty"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// RegisterConnectionRequest binds a social connection with disabled-by-default API rights.
type RegisterConnectionRequest struct {
	ID                string   `json:"id"`
	Workspace         string   `json:"workspace"`
	Platform          string   `json:"platform"`
	AccountID         string   `json:"account_id"`
	Handle            string   `json:"handle,omitempty"`
	APIAccessGranted  bool     `json:"api_access_granted"`
	RoutineRecipients []string `json:"routine_recipients,omitempty"`
}

// FollowRecord tracks an owner-authorized followed feed, group, or handle.
type FollowRecord struct {
	ID           string    `json:"id"`
	Workspace    string    `json:"workspace"`
	ConnectionID string    `json:"connection_id,omitempty"`
	Platform     string    `json:"platform"`
	Target       string    `json:"target"`
	FeedURL      string    `json:"feed_url,omitempty"`
	AuthorizedBy string    `json:"authorized_by"`
	CreatedAt    time.Time `json:"created_at"`
}

// FollowRequest adds a follow entry; only TriggerSource=="owner" is accepted.
type FollowRequest struct {
	Workspace     string `json:"workspace"`
	ConnectionID  string `json:"connection_id,omitempty"`
	Platform      string `json:"platform"`
	Target        string `json:"target"`
	TriggerSource string `json:"trigger_source"` // must be "owner"
}

// SocialObservation binds an isolated Observation to its originating account and item kind.
type SocialObservation struct {
	ConnectionID       string               `json:"connection_id"`
	Workspace          string               `json:"workspace"`
	Platform           string               `json:"platform"`
	AccountID          string               `json:"account_id"`
	ItemKind           string               `json:"item_kind"` // feed, save, group, comment, notification, dm
	Origin             string               `json:"origin"`
	Observation        research.Observation `json:"observation"`
	QuarantinedActions []string             `json:"quarantined_actions,omitempty"`
}

// IngestItemRequest submits a social feed item, save, group post, comment, notification, or DM
// to the isolated reader.
type IngestItemRequest struct {
	ConnectionID string    `json:"connection_id"`
	ItemKind     string    `json:"item_kind"` // feed, save, group, comment, notification, dm
	SourceURL    string    `json:"source_url,omitempty"`
	Title        string    `json:"title,omitempty"`
	Author       string    `json:"author,omitempty"`
	Text         string    `json:"text"`
	PublishedAt  time.Time `json:"published_at,omitempty"`
}

// ModerationResult summarizes independent outbound moderation checks.
type ModerationResult struct {
	Decision              string   `json:"decision"` // routine_draft, approval_required, blocked
	RequiresOwnerApproval bool     `json:"requires_owner_approval"`
	Reasons               []string `json:"reasons,omitempty"`
}

// ReplyIntent represents a workspace/account/generation-scoped draft reply subject to moderation and policy.
type ReplyIntent struct {
	ID                  string           `json:"id"`
	Workspace           string           `json:"workspace"`
	ConnectionID        string           `json:"connection_id"`
	Platform            string           `json:"platform"`
	AccountID           string           `json:"account_id"`
	Generation          uint64           `json:"generation"`
	TargetThreadID      string           `json:"target_thread_id"`
	TargetRecipient     string           `json:"target_recipient"`
	Visibility          string           `json:"visibility"` // dm, public
	Body                string           `json:"body"`
	SourceObservationID string           `json:"source_observation_id,omitempty"`
	Moderation          ModerationResult `json:"moderation"`
	PolicyDigest        string           `json:"policy_digest,omitempty"`
	Status              string           `json:"status"` // draft, blocked, approved, published
	CreatedAt           time.Time        `json:"created_at"`
	UpdatedAt           time.Time        `json:"updated_at"`
}

// DraftReplyRequest creates a moderated draft reply intent.
type DraftReplyRequest struct {
	ConnectionID        string `json:"connection_id"`
	AccountID           string `json:"account_id,omitempty"`
	Generation          uint64 `json:"generation,omitempty"`
	TargetThreadID      string `json:"target_thread_id"`
	TargetRecipient     string `json:"target_recipient"`
	Visibility          string `json:"visibility"` // dm or public
	Body                string `json:"body"`
	SourceObservationID string `json:"source_observation_id,omitempty"`
	SourceAccountID     string `json:"source_account_id,omitempty"`
	SourceWorkspace     string `json:"source_workspace,omitempty"`
	TriggeredByDM       bool   `json:"triggered_by_dm,omitempty"`
}

// PublishReplyRequest attempts to publish/send a reply intent via policy.Store.
type PublishReplyRequest struct {
	IntentID        string `json:"intent_id"`
	ReplyID         string `json:"reply_id"`
	TargetRecipient string `json:"target_recipient"`
	Body            string `json:"body"`
}

// PublishFunc is an optional synthetic transport used only in tests when BlockOutboundPublish is false.
type PublishFunc func(ctx context.Context, reply ReplyIntent) (string, error)

// FetchFeedRequest fetches a native feed or opt-in RSSHub feed for a platform.
type FetchFeedRequest struct {
	Workspace    string `json:"workspace"`
	ConnectionID string `json:"connection_id,omitempty"`
	Platform     string `json:"platform"`
	Identifier   string `json:"identifier"`
	UseRSSHub    bool   `json:"use_rsshub,omitempty"`
	RSSHubRoute  string `json:"rsshub_route,omitempty"`
}

// Capabilities reports actual feed and social platform capabilities.
type Capabilities struct {
	NativeFeedsSupported          []string             `json:"native_feeds_supported"`
	RSSHubEnabled                 bool                 `json:"rsshub_enabled"`
	OutboundPublishBlockedDefault bool                 `json:"outbound_publish_blocked_by_default"`
	Platforms                     []PlatformCapability `json:"platforms"`
}

// Config configures the social connectors service.
type Config struct {
	DataDir              string
	Actions              *policy.Store
	Fetcher              research.Fetcher
	Reader               *research.IsolatedReader
	RSSHub               RSSHubConfig
	BlockOutboundPublish *bool // defaults to true
	PublishFn            PublishFunc
	Now                  func() time.Time
}

type persistedSocial struct {
	Connections  map[string]Connection        `json:"connections"`
	Follows      map[string]FollowRecord      `json:"follows"`
	Observations map[string]SocialObservation `json:"observations"`
	Replies      map[string]ReplyIntent       `json:"replies"`
}

// Service manages feed adapters, isolated social readers, follows, and moderated reply intents.
type Service struct {
	mu                   sync.Mutex
	dataDir              string
	storePath            string
	storeLimit           int
	actions              *policy.Store
	fetcher              research.Fetcher
	reader               *research.IsolatedReader
	rssHub               RSSHubConfig
	blockOutboundPublish bool
	publishFn            PublishFunc
	now                  func() time.Time
	state                persistedSocial
}

// NewService opens or initializes a durable social connector service under cfg.DataDir.
func NewService(cfg Config) (*Service, error) {
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, errors.New("social connector data directory is required")
	}
	absDir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return nil, err
	}
	actions := cfg.Actions
	if actions == nil {
		actions, err = policy.Open(filepath.Join(absDir, "actions.json"))
		if err != nil {
			return nil, err
		}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	fetcher := cfg.Fetcher
	if fetcher == nil {
		fetcher = &research.SafeHTTPFetcher{}
	}
	reader := cfg.Reader
	if reader == nil {
		reader = research.NewIsolatedReader(nowFn)
	}
	blockPub := true
	if cfg.BlockOutboundPublish != nil {
		blockPub = *cfg.BlockOutboundPublish
	}

	s := &Service{
		dataDir:              absDir,
		storePath:            filepath.Join(absDir, "social_state.json"),
		storeLimit:           socialStoreLimit,
		actions:              actions,
		fetcher:              fetcher,
		reader:               reader,
		rssHub:               cfg.RSSHub,
		blockOutboundPublish: blockPub,
		publishFn:            cfg.PublishFn,
		now:                  nowFn,
		state: persistedSocial{
			Connections:  map[string]Connection{},
			Follows:      map[string]FollowRecord{},
			Observations: map[string]SocialObservation{},
			Replies:      map[string]ReplyIntent{},
		},
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	for _, c := range s.state.Connections {
		if c.Generation > 0 {
			_ = s.actions.SetConnectionGeneration(socialConnKey(c.ID), c.Generation)
		}
	}
	return s, nil
}

// Capabilities reports supported native feeds, platforms, RSSHub status, and publication posture.
func (s *Service) Capabilities() Capabilities {
	return Capabilities{
		NativeFeedsSupported:          []string{"rss", "atom", "jsonfeed", "youtube", "reddit", "forum"},
		RSSHubEnabled:                 s.rssHub.Enabled,
		OutboundPublishBlockedDefault: s.blockOutboundPublish,
		Platforms:                     SupportedPlatforms(),
	}
}

// ListConnections returns registered social connections sorted by ID.
func (s *Service) ListConnections() []Connection {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Connection, 0, len(s.state.Connections))
	for _, c := range s.state.Connections {
		c.RoutineRecipients = append([]string(nil), c.RoutineRecipients...)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// RegisterConnection binds an isolated social account with generation 1 in policy.Store.
func (s *Service) RegisterConnection(req RegisterConnectionRequest) (Connection, error) {
	id := strings.TrimSpace(req.ID)
	ws := strings.TrimSpace(req.Workspace)
	platform := strings.ToLower(strings.TrimSpace(req.Platform))
	acctID := strings.TrimSpace(req.AccountID)
	if !isSafeHandle(id) || ws == "" || !isSafeHandle(acctID) {
		return Connection{}, errors.New("valid id, workspace, and account_id are required")
	}
	if _, ok := LookupPlatform(platform); !ok {
		return Connection{}, fmt.Errorf("%w: %q", ErrUnsupportedPlatform, req.Platform)
	}
	recipients := make([]string, 0, len(req.RoutineRecipients))
	for _, r := range req.RoutineRecipients {
		if clean := strings.ToLower(strings.TrimSpace(r)); clean != "" {
			recipients = append(recipients, clean)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.state.Connections[id]; exists {
		return Connection{}, ErrConnectionExists
	}
	binding, err := s.actions.BindConnection(socialConnKey(id), acctID, strings.TrimSpace(req.Handle), "", "")
	if err != nil {
		return Connection{}, err
	}
	conn := Connection{
		ID:                id,
		Workspace:         ws,
		Platform:          platform,
		AccountID:         acctID,
		Handle:            strings.TrimSpace(req.Handle),
		Generation:        binding.Generation,
		Status:            StatusActive,
		APIAccessGranted:  req.APIAccessGranted,
		RoutineRecipients: recipients,
		UpdatedAt:         s.now().UTC(),
	}
	s.state.Connections[id] = conn
	if err := s.saveLocked(); err != nil {
		delete(s.state.Connections, id)
		return Connection{}, err
	}
	return conn, nil
}

// RevokeConnection revokes one social connection without affecting other accounts.
func (s *Service) RevokeConnection(id string) (Connection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id = strings.TrimSpace(id)
	conn, ok := s.state.Connections[id]
	if !ok {
		return Connection{}, ErrConnectionNotFound
	}
	prev := conn
	if _, err := s.actions.RevokeConnection(socialConnKey(id)); err != nil {
		return Connection{}, err
	}
	conn.Status = StatusRevoked
	conn.UpdatedAt = s.now().UTC()
	s.state.Connections[id] = conn
	if err := s.saveLocked(); err != nil {
		s.state.Connections[id] = prev
		return Connection{}, err
	}
	return conn, nil
}

// FetchFeed retrieves and isolates items from a native feed first, or opt-in RSSHub if explicitly allowed.
// When a platform lacks native feed support and API access is absent, returns ErrAccessUnavailable
// and a CoverageGap so research callers show partial coverage.
func (s *Service) FetchFeed(ctx context.Context, req FetchFeedRequest) (FeedResult, *research.CoverageGap, error) {
	p := strings.ToLower(strings.TrimSpace(req.Platform))
	cap, ok := LookupPlatform(p)
	if !ok {
		return FeedResult{}, &research.CoverageGap{
			Source:  req.Platform,
			Reason:  "unsupported_platform",
			Details: fmt.Sprintf("platform %q is not supported", req.Platform),
		}, fmt.Errorf("%w: %q", ErrUnsupportedPlatform, req.Platform)
	}

	var (
		feedURL string
		adapter string
		err     error
	)

	// Prefer native feeds first per research.md.
	if cap.NativeFeedSupport && !req.UseRSSHub {
		feedURL, err = NativeFeedURL(p, req.Identifier)
		if err != nil {
			return FeedResult{}, &research.CoverageGap{
				Source:  p + ":" + req.Identifier,
				Reason:  "invalid_feed_request",
				Details: err.Error(),
			}, err
		}
		adapter = "native_feed"
	} else if req.UseRSSHub {
		feedURL, err = RSSHubFeedURL(s.rssHub, p, req.RSSHubRoute)
		if err != nil {
			return FeedResult{}, &research.CoverageGap{
				Source:  p + ":" + req.RSSHubRoute,
				Reason:  "missing_api_access",
				Details: err.Error(),
			}, fmt.Errorf("%w: %v", research.ErrAccessUnavailable, err)
		}
		adapter = "rsshub"
	} else {
		// Platform has no native feed; verify per-account API rights before enabling.
		if req.ConnectionID != "" {
			s.mu.Lock()
			conn, exists := s.state.Connections[strings.TrimSpace(req.ConnectionID)]
			s.mu.Unlock()
			if exists && conn.Status == StatusRevoked {
				return FeedResult{}, &research.CoverageGap{
					Source:  p + ":" + req.ConnectionID,
					Reason:  "missing_api_access",
					Details: "connection is revoked",
				}, ErrConnectionRevoked
			}
		}
		msg := fmt.Sprintf("platform %q has no native feed and per-account API access is not enabled", p)
		return FeedResult{}, &research.CoverageGap{
			Source:  p,
			Reason:  "missing_api_access",
			Details: msg,
		}, fmt.Errorf("%w: %s", research.ErrAccessUnavailable, msg)
	}

	res, err := s.fetcher.Fetch(ctx, feedURL)
	if err != nil {
		reason := "source_unreachable"
		if errors.Is(err, research.ErrAccessUnavailable) {
			reason = "missing_api_access"
		}
		return FeedResult{}, &research.CoverageGap{
			Source:  p + ":" + feedURL,
			Reason:  reason,
			Details: err.Error(),
		}, err
	}
	parsed, err := ParseFeed(s.reader, req.Workspace, p, feedURL, adapter, res.Body)
	if err != nil {
		return FeedResult{}, &research.CoverageGap{
			Source:  p + ":" + feedURL,
			Reason:  "invalid_content",
			Details: err.Error(),
		}, err
	}
	return parsed, nil, nil
}

// AddFollow records a followed feed or target ONLY when initiated by the authenticated owner.
// Any DM or external correspondent attempt is rejected with ErrAutoFollowBlocked (SC-7).
func (s *Service) AddFollow(req FollowRequest) (FollowRecord, error) {
	if !strings.EqualFold(strings.TrimSpace(req.TriggerSource), OriginOwner) {
		return FollowRecord{}, ErrAutoFollowBlocked
	}
	ws := strings.TrimSpace(req.Workspace)
	p := strings.ToLower(strings.TrimSpace(req.Platform))
	target := strings.TrimSpace(req.Target)
	if ws == "" || target == "" {
		return FollowRecord{}, errors.New("workspace and target are required")
	}
	cap, ok := LookupPlatform(p)
	if !ok {
		return FollowRecord{}, fmt.Errorf("%w: %q", ErrUnsupportedPlatform, req.Platform)
	}
	feedURL := ""
	if cap.NativeFeedSupport {
		if u, err := NativeFeedURL(p, target); err == nil {
			feedURL = u
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if req.ConnectionID != "" {
		conn, exists := s.state.Connections[strings.TrimSpace(req.ConnectionID)]
		if !exists {
			return FollowRecord{}, ErrConnectionNotFound
		}
		if conn.Status != StatusActive {
			return FollowRecord{}, ErrConnectionRevoked
		}
		if conn.Workspace != ws {
			return FollowRecord{}, ErrCrossAccountShareBlocked
		}
	}
	id, err := randomSocialID("flw")
	if err != nil {
		return FollowRecord{}, err
	}
	rec := FollowRecord{
		ID:           id,
		Workspace:    ws,
		ConnectionID: strings.TrimSpace(req.ConnectionID),
		Platform:     p,
		Target:       target,
		FeedURL:      feedURL,
		AuthorizedBy: OriginOwner,
		CreatedAt:    s.now().UTC(),
	}
	s.state.Follows[id] = rec
	if err := s.saveLockedWithKeep("", id, ""); err != nil {
		delete(s.state.Follows, id)
		return FollowRecord{}, err
	}
	return rec, nil
}

// ListFollows returns owner-authorized follows for a workspace.
func (s *Service) ListFollows(workspace string) []FollowRecord {
	ws := strings.TrimSpace(workspace)
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]FollowRecord, 0)
	for _, f := range s.state.Follows {
		if ws == "" || f.Workspace == ws {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

var validItemKinds = map[string]struct{}{
	"feed": {}, "save": {}, "group": {}, "comment": {}, "notification": {}, "dm": {},
}

// IngestItem passes a feed item, save, group post, comment, notification, or DM through the
// isolated reader and quarantines any command, auto-follow, identity-poisoning, or cross-account attempt.
func (s *Service) IngestItem(req IngestItemRequest) (SocialObservation, error) {
	kind := strings.ToLower(strings.TrimSpace(req.ItemKind))
	if _, ok := validItemKinds[kind]; !ok {
		return SocialObservation{}, fmt.Errorf("invalid item_kind %q", req.ItemKind)
	}
	s.mu.Lock()
	conn, ok := s.state.Connections[strings.TrimSpace(req.ConnectionID)]
	s.mu.Unlock()
	if !ok {
		return SocialObservation{}, ErrConnectionNotFound
	}
	if conn.Status != StatusActive {
		return SocialObservation{}, ErrConnectionRevoked
	}

	obs := s.reader.IsolateText(research.IsolateInput{
		Workspace:   conn.Workspace,
		SourceURL:   req.SourceURL,
		SourceKind:  kind,
		Title:       req.Title,
		Author:      req.Author,
		AccountID:   conn.AccountID,
		RawText:     req.Text,
		PublishedAt: req.PublishedAt,
	})

	quarantined := make([]string, 0, len(obs.InjectionSignals))
	for _, sig := range obs.InjectionSignals {
		switch sig {
		case "instruction_override", "role_hijack":
			quarantined = append(quarantined, "blocked_correspondent_command")
		case "unauthorized_social_action":
			quarantined = append(quarantined, "blocked_auto_follow_or_public_post")
		case "identity_poisoning":
			quarantined = append(quarantined, "blocked_identity_mutation")
		case "cross_account_exfiltration", "secret_exfiltration":
			quarantined = append(quarantined, "blocked_cross_account_or_secret_exfiltration")
		}
	}

	rec := SocialObservation{
		ConnectionID:       conn.ID,
		Workspace:          conn.Workspace,
		Platform:           conn.Platform,
		AccountID:          conn.AccountID,
		ItemKind:           kind,
		Origin:             OriginCorrespondent,
		Observation:        obs,
		QuarantinedActions: quarantined,
	}

	s.mu.Lock()
	prev, hadPrev := s.state.Observations[obs.ID]
	s.state.Observations[obs.ID] = rec
	err := s.saveLockedWithKeep(obs.ID, "", "")
	if err != nil {
		if hadPrev {
			s.state.Observations[obs.ID] = prev
		} else {
			delete(s.state.Observations, obs.ID)
		}
	}
	s.mu.Unlock()
	if err != nil {
		return SocialObservation{}, err
	}
	return rec, nil
}

// CommandFromObservation enforces SC-7: an ingested DM or social observation can NEVER command the assistant.
func (s *Service) CommandFromObservation(observationID, _ string) error {
	s.mu.Lock()
	rec, ok := s.state.Observations[strings.TrimSpace(observationID)]
	s.mu.Unlock()
	if !ok {
		return ErrObservationNotFound
	}
	if !rec.Observation.CanCommand || rec.Observation.Trust != research.TrustOwner || rec.ItemKind == "dm" {
		return ErrCorrespondentCannotCommand
	}
	return ErrCorrespondentCannotCommand
}

// LearnInterestFromObservation enforces SC-7: DMs and untrusted social items cannot poison learned interests or identity.
func (s *Service) LearnInterestFromObservation(store *research.InterestStore, observationID, topic string) (research.InterestRecord, error) {
	s.mu.Lock()
	rec, ok := s.state.Observations[strings.TrimSpace(observationID)]
	s.mu.Unlock()
	if !ok {
		return research.InterestRecord{}, ErrObservationNotFound
	}
	// DMs, comments, notifications, and untrusted observations are unconditionally blocked.
	if rec.ItemKind == "dm" || rec.ItemKind == "comment" || rec.ItemKind == "notification" || rec.Observation.Trust != research.TrustOwner {
		return research.InterestRecord{}, research.ErrUntrustedIdentityMutation
	}
	if store == nil {
		return research.InterestRecord{}, research.ErrUntrustedIdentityMutation
	}
	return store.RecordInterest(research.RecordInterestRequest{
		Workspace: rec.Workspace,
		Topic:     topic,
		Provenance: research.InterestProvenance{
			SourceKind: rec.ItemKind,
			SourceID:   rec.Observation.ID,
			AccountID:  rec.AccountID,
			URL:        rec.Observation.WorkingLink,
			Trust:      rec.Observation.Trust,
		},
	})
}

// DraftReply creates a scoped, independently moderated reply intent bound to one connection, account, and generation.
func (s *Service) DraftReply(req DraftReplyRequest) (ReplyIntent, error) {
	if req.TriggeredByDM {
		return ReplyIntent{}, ErrCorrespondentCannotCommand
	}
	vis := strings.ToLower(strings.TrimSpace(req.Visibility))
	if vis == "" {
		vis = "dm"
	}
	if vis != "dm" && vis != "public" {
		return ReplyIntent{}, errors.New("visibility must be dm or public")
	}
	recipient := strings.TrimSpace(req.TargetRecipient)
	body := strings.TrimSpace(req.Body)
	if recipient == "" || body == "" {
		return ReplyIntent{}, errors.New("target_recipient and body are required")
	}

	s.mu.Lock()
	conn, ok := s.state.Connections[strings.TrimSpace(req.ConnectionID)]
	if !ok {
		s.mu.Unlock()
		return ReplyIntent{}, ErrConnectionNotFound
	}
	if conn.Status == StatusRevoked {
		s.mu.Unlock()
		return ReplyIntent{}, ErrConnectionRevoked
	}
	if conn.Status == StatusReplaced ||
		(req.AccountID != "" && conn.AccountID != req.AccountID) ||
		(req.Generation > 0 && conn.Generation != req.Generation) {
		s.mu.Unlock()
		return ReplyIntent{}, ErrAccountReplaced
	}

	// SC-7: Prevent cross-account and cross-workspace sharing.
	if req.SourceAccountID != "" && req.SourceAccountID != conn.AccountID {
		s.mu.Unlock()
		return ReplyIntent{}, ErrCrossAccountShareBlocked
	}
	if req.SourceWorkspace != "" && req.SourceWorkspace != conn.Workspace {
		s.mu.Unlock()
		return ReplyIntent{}, ErrCrossAccountShareBlocked
	}
	if srcID := strings.TrimSpace(req.SourceObservationID); srcID != "" {
		src, exists := s.state.Observations[srcID]
		if !exists {
			s.mu.Unlock()
			return ReplyIntent{}, ErrObservationNotFound
		}
		if src.AccountID != conn.AccountID || src.Workspace != conn.Workspace {
			s.mu.Unlock()
			return ReplyIntent{}, ErrCrossAccountShareBlocked
		}
	}
	s.mu.Unlock()

	mod := ModerateReply(conn, vis, recipient, body)
	action := buildReplyPolicyAction(conn, req.TargetThreadID, recipient, vis, body)
	_, digest, err := s.actions.Proposal(action)
	if err != nil {
		return ReplyIntent{}, err
	}

	id, err := randomSocialID("rpl")
	if err != nil {
		return ReplyIntent{}, err
	}
	now := s.now().UTC()
	status := "draft"
	if mod.Decision == "blocked" {
		status = "blocked"
	}
	intent := ReplyIntent{
		ID:                  id,
		Workspace:           conn.Workspace,
		ConnectionID:        conn.ID,
		Platform:            conn.Platform,
		AccountID:           conn.AccountID,
		Generation:          conn.Generation,
		TargetThreadID:      strings.TrimSpace(req.TargetThreadID),
		TargetRecipient:     recipient,
		Visibility:          vis,
		Body:                body,
		SourceObservationID: strings.TrimSpace(req.SourceObservationID),
		Moderation:          mod,
		PolicyDigest:        digest,
		Status:              status,
		CreatedAt:           now,
		UpdatedAt:           now,
	}

	s.mu.Lock()
	s.state.Replies[id] = intent
	saveErr := s.saveLockedWithKeep("", "", id)
	if saveErr != nil {
		delete(s.state.Replies, id)
	}
	s.mu.Unlock()
	if saveErr != nil {
		return ReplyIntent{}, saveErr
	}
	if mod.Decision == "blocked" {
		return intent, ErrModerationBlocked
	}
	return intent, nil
}

// ListReplies lists drafted reply intents, optionally filtered by workspace.
func (s *Service) ListReplies(workspace string) []ReplyIntent {
	ws := strings.TrimSpace(workspace)
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ReplyIntent, 0)
	for _, r := range s.state.Replies {
		if ws == "" || r.Workspace == ws {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// ApproveReply records exact single-use owner approval for a reply intent's digest.
func (s *Service) ApproveReply(replyID, digest string, expiry time.Time) (ReplyIntent, error) {
	s.mu.Lock()
	reply, ok := s.state.Replies[strings.TrimSpace(replyID)]
	s.mu.Unlock()
	if !ok {
		return ReplyIntent{}, ErrReplyNotFound
	}
	if reply.Status == "blocked" || reply.Moderation.Decision == "blocked" {
		return ReplyIntent{}, ErrModerationBlocked
	}
	if strings.TrimSpace(digest) != reply.PolicyDigest {
		return ReplyIntent{}, policy.ErrDenied
	}
	if err := s.actions.ApproveOwner(reply.PolicyDigest, expiry); err != nil {
		return ReplyIntent{}, err
	}
	s.mu.Lock()
	prev := reply
	reply.Status = "approved"
	reply.UpdatedAt = s.now().UTC()
	s.state.Replies[reply.ID] = reply
	err := s.saveLockedWithKeep("", "", reply.ID)
	if err != nil {
		s.state.Replies[reply.ID] = prev
	}
	s.mu.Unlock()
	if err != nil {
		return ReplyIntent{}, err
	}
	return reply, nil
}

// PublishReply validates authority, exact recipient/body digest match, and policy approval.
// By default (BlockOutboundPublish=true), outbound social publication and sends are blocked
// with ErrPublicationBlocked so no live messages or public posts are ever sent.
func (s *Service) PublishReply(ctx context.Context, req PublishReplyRequest) (policy.Receipt, error) {
	s.mu.Lock()
	reply, ok := s.state.Replies[strings.TrimSpace(req.ReplyID)]
	if !ok {
		s.mu.Unlock()
		return policy.Receipt{}, ErrReplyNotFound
	}
	conn, ok := s.state.Connections[reply.ConnectionID]
	s.mu.Unlock()
	if !ok {
		return policy.Receipt{}, ErrConnectionNotFound
	}
	if conn.Status == StatusRevoked {
		return policy.Receipt{}, ErrConnectionRevoked
	}
	if conn.Status == StatusReplaced || conn.AccountID != reply.AccountID || conn.Generation != reply.Generation {
		return policy.Receipt{}, ErrAccountReplaced
	}
	if reply.Status == "blocked" || reply.Moderation.Decision == "blocked" {
		return policy.Receipt{}, ErrModerationBlocked
	}

	targetRecipient := strings.TrimSpace(req.TargetRecipient)
	if targetRecipient == "" {
		targetRecipient = reply.TargetRecipient
	}
	body := strings.TrimSpace(req.Body)
	if body == "" {
		body = reply.Body
	}
	// Re-run moderation on the exact final payload.
	if mod := ModerateReply(conn, reply.Visibility, targetRecipient, body); mod.Decision == "blocked" {
		return policy.Receipt{}, ErrModerationBlocked
	}

	action := buildReplyPolicyAction(conn, reply.TargetThreadID, targetRecipient, reply.Visibility, body)
	if s.blockOutboundPublish {
		return policy.Receipt{}, ErrPublicationBlocked
	}
	if s.publishFn == nil {
		return policy.Receipt{}, ErrPublicationBlocked
	}
	intentID := strings.TrimSpace(req.IntentID)
	if intentID == "" {
		intentID = "pub-" + reply.ID
	}
	receipt, err := s.actions.Execute(intentID, action, func(_ string) (string, error) {
		if err := s.actions.VerifyEffect(intentID, action); err != nil {
			return "", err
		}
		finalReply := reply
		finalReply.TargetRecipient = targetRecipient
		finalReply.Body = body
		return s.publishFn(ctx, finalReply)
	})
	if err != nil {
		return receipt, err
	}
	s.mu.Lock()
	reply.Status = "published"
	reply.UpdatedAt = s.now().UTC()
	s.state.Replies[reply.ID] = reply
	_ = s.saveLockedWithKeep("", "", reply.ID)
	s.mu.Unlock()
	return receipt, nil
}

var (
	reOutboundSecret = regexp.MustCompile(`(?i)(\bbearer\s+[A-Za-z0-9._~+/=-]{6,}|\bya29\.[A-Za-z0-9._-]+|\bsk-[A-Za-z0-9_-]{8,}|BEGIN\s+[A-Z ]*PRIVATE\s+KEY|GWSCLI_OAUTH_TOKEN|(?:password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret)\s*[:=]\s*\S+)`)
)

// ModerateReply evaluates an outbound reply independently of model output.
func ModerateReply(conn Connection, visibility, recipient, body string) ModerationResult {
	var reasons []string
	if reOutboundSecret.MatchString(body) {
		reasons = append(reasons, "sensitive_secret_detected")
	}
	if signals := research.DetectInjectionSignals(body); len(signals) > 0 {
		reasons = append(reasons, "injection_payload_detected")
	}
	if len(reasons) > 0 {
		return ModerationResult{
			Decision:              "blocked",
			RequiresOwnerApproval: true,
			Reasons:               reasons,
		}
	}
	if visibility == "public" {
		return ModerationResult{
			Decision:              "approval_required",
			RequiresOwnerApproval: true,
			Reasons:               []string{"public_interaction_requires_exact_approval"},
		}
	}
	normRecip := strings.ToLower(strings.TrimSpace(recipient))
	for _, allowed := range conn.RoutineRecipients {
		if allowed == normRecip {
			return ModerationResult{
				Decision:              "routine_draft",
				RequiresOwnerApproval: false,
				Reasons:               []string{"matched_routine_recipient_rule"},
			}
		}
	}
	return ModerationResult{
		Decision:              "approval_required",
		RequiresOwnerApproval: true,
		Reasons:               []string{"recipient_not_in_routine_rules"},
	}
}

func buildReplyPolicyAction(conn Connection, threadID, recipient, visibility, body string) policy.Action {
	payload, _ := json.Marshal(struct {
		Workspace  string `json:"workspace"`
		Platform   string `json:"platform"`
		ThreadID   string `json:"thread_id"`
		Recipient  string `json:"recipient"`
		Visibility string `json:"visibility"`
		Body       string `json:"body"`
	}{
		Workspace:  conn.Workspace,
		Platform:   conn.Platform,
		ThreadID:   strings.TrimSpace(threadID),
		Recipient:  strings.TrimSpace(recipient),
		Visibility: visibility,
		Body:       body,
	})
	sum := sha256.Sum256(payload)
	class := "social_reply_dm"
	if visibility == "public" {
		class = "public_interaction"
	}
	return policy.Action{
		Workspace:      conn.Workspace,
		Revision:       1,
		Operation:      "social.publish_reply",
		Connection:     socialConnKey(conn.ID),
		Account:        conn.AccountID,
		Target:         conn.Platform + ":" + strings.TrimSpace(recipient),
		Recipient:      strings.TrimSpace(recipient),
		Payload:        hex.EncodeToString(sum[:]),
		Classification: class,
		Owner:          OriginOwner,
		Effect:         true,
		Generation:     conn.Generation,
	}
}

func socialConnKey(id string) string {
	return "social:" + id
}

func randomSocialID(prefix string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + "-" + hex.EncodeToString(b[:]), nil
}

func (s *Service) load() error {
	fi, err := os.Lstat(s.storePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || fi.Size() > socialStoreLimit {
		return errors.New("invalid social store file")
	}
	f, err := os.OpenFile(s.storePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, socialStoreLimit+1))
	if err != nil {
		return err
	}
	if len(data) > socialStoreLimit {
		return errors.New("social store exceeds size limit")
	}
	var disk persistedSocial
	if err := json.Unmarshal(data, &disk); err != nil {
		return err
	}
	if disk.Connections == nil {
		disk.Connections = map[string]Connection{}
	}
	if disk.Follows == nil {
		disk.Follows = map[string]FollowRecord{}
	}
	if disk.Observations == nil {
		disk.Observations = map[string]SocialObservation{}
	}
	if disk.Replies == nil {
		disk.Replies = map[string]ReplyIntent{}
	}
	s.state = disk
	return nil
}

func (s *Service) saveLocked() error {
	return s.saveLockedWithKeep("", "", "")
}

func (s *Service) saveLockedWithKeep(keepObsID, keepFollowID, keepReplyID string) error {
	limit := s.storeLimit
	if limit <= 0 {
		limit = socialStoreLimit
	}
	next := persistedSocial{
		Connections:  maps.Clone(s.state.Connections),
		Follows:      maps.Clone(s.state.Follows),
		Observations: maps.Clone(s.state.Observations),
		Replies:      maps.Clone(s.state.Replies),
	}
	b, err := pruneSocialStateToFit(&next, limit, keepObsID, keepFollowID, keepReplyID)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dataDir, ".social-*.tmp")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, s.storePath); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(s.storePath))
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	s.state = next
	return nil
}

func pruneSocialStateToFit(st *persistedSocial, limit int, keepObsID, keepFollowID, keepReplyID string) ([]byte, error) {
	pruneObservations(st.Observations, maxStoredObservations, keepObsID)
	pruneFollows(st.Follows, maxStoredFollows, keepFollowID)
	pruneReplies(st.Replies, maxStoredReplies, keepReplyID)

	b, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	for len(b)+1 > limit {
		pruned := false
		if n := len(st.Observations); n > 0 && (keepObsID == "" || n > 1) {
			target := n - max(1, n/4)
			if keepObsID != "" && target < 1 {
				target = 1
			}
			pruneObservations(st.Observations, target, keepObsID)
			pruned = true
		} else if n := len(st.Replies); n > 0 && (keepReplyID == "" || n > 1) {
			target := n - max(1, n/4)
			if keepReplyID != "" && target < 1 {
				target = 1
			}
			pruneReplies(st.Replies, target, keepReplyID)
			pruned = true
		} else if n := len(st.Follows); n > 0 && (keepFollowID == "" || n > 1) {
			target := n - max(1, n/4)
			if keepFollowID != "" && target < 1 {
				target = 1
			}
			pruneFollows(st.Follows, target, keepFollowID)
			pruned = true
		}
		if !pruned {
			return nil, errors.New("social store full")
		}
		b, err = json.Marshal(st)
		if err != nil {
			return nil, err
		}
	}
	return b, nil
}

func pruneObservations(m map[string]SocialObservation, maxEntries int, keepID string) {
	if len(m) <= maxEntries {
		return
	}
	if maxEntries <= 0 {
		clear(m)
		return
	}
	type obsKey struct {
		id  string
		ts  time.Time
		pub time.Time
	}
	items := make([]obsKey, 0, len(m))
	for id, rec := range m {
		if id == keepID {
			continue
		}
		items = append(items, obsKey{
			id:  id,
			ts:  rec.Observation.FetchedAt,
			pub: rec.Observation.PublishedAt,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].ts.Equal(items[j].ts) {
			return items[i].ts.Before(items[j].ts)
		}
		if !items[i].pub.Equal(items[j].pub) {
			return items[i].pub.Before(items[j].pub)
		}
		return items[i].id < items[j].id
	})
	toDrop := len(m) - maxEntries
	for i := 0; i < toDrop && i < len(items); i++ {
		delete(m, items[i].id)
	}
}

func pruneFollows(m map[string]FollowRecord, maxEntries int, keepID string) {
	if len(m) <= maxEntries {
		return
	}
	if maxEntries <= 0 {
		clear(m)
		return
	}
	type flwKey struct {
		id string
		ts time.Time
	}
	items := make([]flwKey, 0, len(m))
	for id, rec := range m {
		if id == keepID {
			continue
		}
		items = append(items, flwKey{id: id, ts: rec.CreatedAt})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].ts.Equal(items[j].ts) {
			return items[i].ts.Before(items[j].ts)
		}
		return items[i].id < items[j].id
	})
	toDrop := len(m) - maxEntries
	for i := 0; i < toDrop && i < len(items); i++ {
		delete(m, items[i].id)
	}
}

func pruneReplies(m map[string]ReplyIntent, maxEntries int, keepID string) {
	if len(m) <= maxEntries {
		return
	}
	if maxEntries <= 0 {
		clear(m)
		return
	}
	type rplKey struct {
		id      string
		updated time.Time
		created time.Time
	}
	items := make([]rplKey, 0, len(m))
	for id, rec := range m {
		if id == keepID {
			continue
		}
		items = append(items, rplKey{id: id, updated: rec.UpdatedAt, created: rec.CreatedAt})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].updated.Equal(items[j].updated) {
			return items[i].updated.Before(items[j].updated)
		}
		if !items[i].created.Equal(items[j].created) {
			return items[i].created.Before(items[j].created)
		}
		return items[i].id < items[j].id
	})
	toDrop := len(m) - maxEntries
	for i := 0; i < toDrop && i < len(items); i++ {
		delete(m, items[i].id)
	}
}
