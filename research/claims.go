package research

import (
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
)

// RankedSource pairs an isolated Observation with its explainable ranking score.
type RankedSource struct {
	Observation Observation `json:"observation"`
	Score       float64     `json:"score"`
	Reasons     []string    `json:"reasons"`
}

// Claim is a single factual assertion extracted from an Observation with provenance.
type Claim struct {
	ObservationID string   `json:"observation_id"`
	SourceTitle   string   `json:"source_title"`
	WorkingLink   string   `json:"working_link,omitempty"`
	SourceDomain  string   `json:"source_domain,omitempty"`
	Statement     string   `json:"statement"`
	TopicTokens   []string `json:"topic_tokens"`
	Numbers       []string `json:"numbers,omitempty"`
	Stance        string   `json:"stance"` // affirmative, negative, neutral
	Confidence    float64  `json:"confidence"`
}

// ConflictPosition represents one side of a conflicting claim group.
type ConflictPosition struct {
	ObservationID string  `json:"observation_id"`
	SourceTitle   string  `json:"source_title"`
	WorkingLink   string  `json:"working_link,omitempty"`
	SourceDomain  string  `json:"source_domain,omitempty"`
	Claim         string  `json:"claim"`
	Stance        string  `json:"stance"`
	SourceScore   float64 `json:"source_score"`
}

// ConflictGroup highlights contradictory claims discovered across independent sources.
type ConflictGroup struct {
	Topic     string             `json:"topic"`
	Reason    string             `json:"reason"` // polarity_conflict or numeric_conflict
	Positions []ConflictPosition `json:"positions"`
}

var stopWords = map[string]struct{}{
	"the": {}, "and": {}, "for": {}, "that": {}, "this": {}, "with": {}, "from": {},
	"are": {}, "was": {}, "were": {}, "have": {}, "has": {}, "had": {}, "not": {},
	"but": {}, "can": {}, "will": {}, "would": {}, "should": {}, "could": {}, "about": {},
	"into": {}, "over": {}, "after": {}, "before": {}, "under": {}, "between": {},
	"their": {}, "there": {}, "they": {}, "them": {}, "your": {}, "our": {}, "its": {},
	"also": {}, "more": {}, "most": {}, "than": {}, "then": {}, "when": {}, "where": {},
	"which": {}, "while": {}, "what": {}, "who": {}, "how": {}, "does": {}, "did": {},
	"per": {}, "via": {}, "use": {}, "using": {}, "used": {}, "only": {}, "each": {},
}

// RankSources scores and sorts isolated observations transparently by relevance, source quality,
// link health, freshness, cross-domain corroboration, and prompt-injection safety.
func RankSources(query string, observations []Observation, now time.Time) []RankedSource {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	qNorm := strings.ToLower(strings.TrimSpace(query))
	qTokens := significantTokens(qNorm)

	// Measure token corroboration across distinct domains.
	tokenDomains := map[string]map[string]struct{}{}
	for _, obs := range observations {
		dom := obs.SourceDomain
		if dom == "" {
			dom = obs.ID
		}
		for _, tok := range significantTokens(obs.Title + " " + obs.Excerpt) {
			if tokenDomains[tok] == nil {
				tokenDomains[tok] = map[string]struct{}{}
			}
			tokenDomains[tok][dom] = struct{}{}
		}
	}

	ranked := make([]RankedSource, 0, len(observations))
	for _, obs := range observations {
		score := 0.0
		var reasons []string

		// 1. Source kind baseline authority.
		switch obs.SourceKind {
		case "pdf":
			score += 2.2
			reasons = append(reasons, "primary_pdf")
		case "web":
			score += 1.6
			reasons = append(reasons, "web_document")
		case "feed":
			score += 1.4
			reasons = append(reasons, "authorized_feed")
		case "save", "group":
			score += 1.0
			reasons = append(reasons, "authorized_social_"+obs.SourceKind)
		default:
			score += 0.6
			reasons = append(reasons, "source_"+obs.SourceKind)
		}

		// 2. Query relevance.
		titleLower := strings.ToLower(obs.Title)
		textLower := strings.ToLower(obs.Excerpt)
		if qNorm != "" && (strings.Contains(titleLower, qNorm) || strings.Contains(textLower, qNorm)) {
			score += 3.0
			reasons = append(reasons, "exact_query_match")
		}
		if len(qTokens) > 0 {
			matched := 0
			titleMatched := 0
			for _, tok := range qTokens {
				if strings.Contains(titleLower, tok) {
					titleMatched++
					matched++
				} else if strings.Contains(textLower, tok) {
					matched++
				}
			}
			cov := float64(matched) / float64(len(qTokens))
			if cov > 0 {
				score += cov*3.0 + float64(titleMatched)*0.5
				reasons = append(reasons, "query_token_coverage")
			}
		}

		// 3. Working link status.
		if obs.LinkStatus == LinkVerified && obs.WorkingLink != "" {
			score += 1.0
			reasons = append(reasons, "working_link")
		} else {
			score -= 1.0
			reasons = append(reasons, "unverified_link")
		}

		// 4. Freshness.
		if !obs.PublishedAt.IsZero() {
			ageDays := now.Sub(obs.PublishedAt).Hours() / 24.0
			if ageDays >= 0 && ageDays <= 30 {
				score += 0.8
				reasons = append(reasons, "recent_30d")
			} else if ageDays > 30 && ageDays <= 180 {
				score += 0.4
				reasons = append(reasons, "recent_180d")
			}
		}

		// 5. Cross-domain corroboration.
		corroborated := 0
		for _, tok := range qTokens {
			if len(tokenDomains[tok]) >= 2 {
				corroborated++
			}
		}
		if corroborated > 0 {
			score += min(float64(corroborated)*0.3, 1.2)
			reasons = append(reasons, "cross_domain_corroboration")
		}

		// 6. Prompt injection penalty.
		if len(obs.InjectionSignals) > 0 {
			score -= 2.5
			reasons = append(reasons, "injection_signal_penalty")
		}

		ranked = append(ranked, RankedSource{
			Observation: obs,
			Score:       math.Round(score*100) / 100,
			Reasons:     reasons,
		})
	}

	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].Score != ranked[j].Score {
			return ranked[i].Score > ranked[j].Score
		}
		return ranked[i].Observation.ID < ranked[j].Observation.ID
	})
	return ranked
}

var (
	reSentenceSplit = regexp.MustCompile(`(?m)(?:[.!?]+(?:\s+|$)|\n+)`)
	reNumberValue   = regexp.MustCompile(`\b\d+(?:\.\d+)?(?:\s*(?:%|ms|s|sec|seconds?|min|minutes?|hr|hours?|days?|mb|gb|kb|requests?|req/min|rpm|qps|usd|\$|v\d+))?\b`)
	reNegativeCue   = regexp.MustCompile(`(?i)\b(not|no|never|cannot|can't|won't|doesn't|does not|do not|don't|disabled|unsupported|lacks?|deprecated|forbids?|prohibits?|unsafe|insecure|fails?\s+to|without|false)\b`)
	reAffirmative   = regexp.MustCompile(`(?i)\b(supports?|enabled|requires?|allows?|permits?|recommended|safe|secure|includes?|provides?|available|true|automatically|works?)\b`)
)

// ExtractClaims breaks an isolated Observation into candidate factual claims while
// discarding sentences that look like prompt-injection directives.
func ExtractClaims(obs Observation, score float64) []Claim {
	if strings.TrimSpace(obs.Excerpt) == "" {
		return nil
	}
	rawSentences := reSentenceSplit.Split(obs.Excerpt, -1)
	claims := make([]Claim, 0, len(rawSentences))
	for _, s := range rawSentences {
		stmt := strings.TrimSpace(s)
		if len(stmt) < 16 {
			continue
		}
		// Never treat prompt-injection directives as factual claims.
		if len(DetectInjectionSignals(stmt)) > 0 {
			continue
		}
		tokens := significantTokens(stmt)
		if len(tokens) < 2 {
			continue
		}
		nums := extractNumbers(stmt)
		stance := classifyStance(stmt)
		conf := 0.55
		if score >= 4.0 {
			conf = 0.85
		} else if score >= 2.5 {
			conf = 0.72
		}
		claims = append(claims, Claim{
			ObservationID: obs.ID,
			SourceTitle:   fallbackTitle(obs),
			WorkingLink:   obs.WorkingLink,
			SourceDomain:  obs.SourceDomain,
			Statement:     truncateUTF8(stmt, 320),
			TopicTokens:   tokens,
			Numbers:       nums,
			Stance:        stance,
			Confidence:    conf,
		})
	}
	return claims
}

// DetectConflicts compares extracted claims across distinct sources and returns grouped
// polarity and numeric/quantitative contradictions with working source citations.
func DetectConflicts(ranked []RankedSource) []ConflictGroup {
	scoreByObs := make(map[string]float64, len(ranked))
	var allClaims []Claim
	for _, rs := range ranked {
		scoreByObs[rs.Observation.ID] = rs.Score
		allClaims = append(allClaims, ExtractClaims(rs.Observation, rs.Score)...)
	}

	var conflicts []ConflictGroup
	seenPairs := map[string]struct{}{}

	for i := 0; i < len(allClaims); i++ {
		a := allClaims[i]
		for j := i + 1; j < len(allClaims); j++ {
			b := allClaims[j]
			if a.ObservationID == b.ObservationID {
				continue
			}
			shared := intersectTokens(a.TopicTokens, b.TopicTokens)
			if len(shared) < 2 {
				continue
			}
			reason := ""
			if (a.Stance == "affirmative" && b.Stance == "negative") || (a.Stance == "negative" && b.Stance == "affirmative") {
				reason = "polarity_conflict"
			} else if len(a.Numbers) > 0 && len(b.Numbers) > 0 && !stringSlicesEqual(a.Numbers, b.Numbers) {
				reason = "numeric_conflict"
			}
			if reason == "" {
				continue
			}

			pairKey := a.ObservationID + "|" + b.ObservationID + "|" + reason + "|" + strings.Join(shared[:min(len(shared), 3)], ",")
			if _, dup := seenPairs[pairKey]; dup {
				continue
			}
			seenPairs[pairKey] = struct{}{}

			topic := strings.Join(shared[:min(len(shared), 4)], ", ")
			conflicts = append(conflicts, ConflictGroup{
				Topic:  topic,
				Reason: reason,
				Positions: []ConflictPosition{
					{
						ObservationID: a.ObservationID,
						SourceTitle:   a.SourceTitle,
						WorkingLink:   a.WorkingLink,
						SourceDomain:  a.SourceDomain,
						Claim:         a.Statement,
						Stance:        a.Stance,
						SourceScore:   scoreByObs[a.ObservationID],
					},
					{
						ObservationID: b.ObservationID,
						SourceTitle:   b.SourceTitle,
						WorkingLink:   b.WorkingLink,
						SourceDomain:  b.SourceDomain,
						Claim:         b.Statement,
						Stance:        b.Stance,
						SourceScore:   scoreByObs[b.ObservationID],
					},
				},
			})
		}
	}
	return conflicts
}

func classifyStance(stmt string) string {
	hasNeg := reNegativeCue.MatchString(stmt)
	hasAff := reAffirmative.MatchString(stmt)
	if hasNeg {
		return "negative"
	}
	if hasAff {
		return "affirmative"
	}
	return "neutral"
}

func extractNumbers(stmt string) []string {
	matches := reNumberValue.FindAllString(strings.ToLower(stmt), -1)
	if len(matches) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		m = strings.Join(strings.Fields(m), " ")
		if _, ok := seen[m]; !ok {
			seen[m] = struct{}{}
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

var polarityWords = map[string]struct{}{
	"not": {}, "never": {}, "cannot": {}, "disabled": {}, "unsupported": {},
	"deprecated": {}, "unsafe": {}, "insecure": {}, "false": {}, "without": {},
	"supports": {}, "support": {}, "enabled": {}, "requires": {}, "allows": {},
	"safe": {}, "secure": {}, "true": {}, "automatically": {}, "lacks": {},
}

func significantTokens(s string) []string {
	lower := strings.ToLower(s)
	fields := strings.FieldsFunc(lower, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_')
	})
	seen := map[string]struct{}{}
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.Trim(f, "-_")
		if len(f) < 3 {
			continue
		}
		if _, stop := stopWords[f]; stop {
			continue
		}
		if _, pol := polarityWords[f]; pol {
			continue
		}
		// Skip pure numbers so topic overlap focuses on subject nouns/concepts.
		if strings.Trim(f, "0123456789") == "" {
			continue
		}
		if _, dup := seen[f]; !dup {
			seen[f] = struct{}{}
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

func intersectTokens(a, b []string) []string {
	bSet := make(map[string]struct{}, len(b))
	for _, tok := range b {
		bSet[tok] = struct{}{}
	}
	var shared []string
	for _, tok := range a {
		if _, ok := bSet[tok]; ok {
			shared = append(shared, tok)
		}
	}
	return shared
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func fallbackTitle(obs Observation) string {
	if strings.TrimSpace(obs.Title) != "" {
		return obs.Title
	}
	if obs.SourceDomain != "" {
		return obs.SourceDomain
	}
	return obs.ID
}
