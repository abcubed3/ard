package ard

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	// MaxSubCatalogDepth is the ARD §5.2 RECOMMENDED recursion limit for nested
	// application/ai-catalog+json manifests.
	MaxSubCatalogDepth = 4
)

// FallbackSynthesizer optionally synthesizes ARD entries from non-ARD discovery
// profiles (e.g. UCP, A2A, MCP cards) when no ARD manifest is found via §5.1.
type FallbackSynthesizer func(ctx context.Context, domain, baseURL string, client *http.Client, now time.Time) (entries []CrawledEntry, sourceURL string, method string)

// EntryAttestorConfig attaches a third-party signed TrustManifest attestation
// to every accepted crawled entry.
type EntryAttestorConfig struct {
	Signer          crypto.Signer
	DID             string
	KeyID           string
	TrustSchemaID   string
	AttestationType string
	AttestationURI  func(domain string) string
	Description     string
	TTL             time.Duration
}

// CrawlerConfig configures the open-web ARD crawler.
type CrawlerConfig struct {
	HTTPClient          *http.Client
	TXTLookup           func(ctx context.Context, name string) ([]string, error)
	AllowLoopback       bool
	AllowPrivate        bool
	BaseURL             string // optional test override (e.g. httptest server URL)
	FallbackSynthesizer FallbackSynthesizer
	Attestor            *EntryAttestorConfig
	Now                 func() time.Time
}

// CrawledEntry pairs an accepted ARD Entry with its verification result.
type CrawledEntry struct {
	Entry       Entry                   `json:"entry"`
	Trust       TrustVerificationResult `json:"trust"`
	Synthesized bool                    `json:"synthesized,omitempty"`
}

// CrawlResult reports the outcome of crawling one commerce domain.
type CrawlResult struct {
	Domain          string             `json:"domain"`
	SourceURL       string             `json:"sourceUrl"`
	DiscoveryMethod string             `json:"discoveryMethod"`
	ETag            string             `json:"etag,omitempty"`
	NotModified     bool               `json:"notModified,omitempty"`
	Entries         []CrawledEntry     `json:"entries"`
	Conformance     *ConformanceReport `json:"conformance,omitempty"`
	Warnings        []string           `json:"warnings,omitempty"`
	RejectedURNs    []string           `json:"rejectedUrns,omitempty"`
	DepthReached    int                `json:"depthReached"`
	FetchedURLs     int                `json:"fetchedUrls"`
	CrawledAt       string             `json:"crawledAt"`
}

// Crawler discovers, traverses, verifies, and optionally attests ARD v1.0
// catalogs across open-web commerce domains.
type Crawler struct {
	cfg CrawlerConfig
}

// NewCrawler constructs an SSRF-safe ARD Crawler.
func NewCrawler(cfg CrawlerConfig) *Crawler {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = NewSafeHTTPClient(8*time.Second, cfg.AllowLoopback, cfg.AllowPrivate)
	}
	if cfg.TXTLookup == nil {
		cfg.TXTLookup = net.DefaultResolver.LookupTXT
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Crawler{cfg: cfg}
}

// CrawlDomain executes all 5 ARD §5.1 discovery mechanisms in priority order,
// traverses nested sub-catalogs up to MaxSubCatalogDepth with cycle detection,
// enforces §4.5.1 anti-squatting, and falls back to UCP/A2A synthesis.
func (c *Crawler) CrawlDomain(ctx context.Context, rawDomain string, prevETag string) (*CrawlResult, error) {
	domain, err := NormalizePublisherHost(rawDomain)
	if err != nil {
		return nil, fmt.Errorf("ard crawler: invalid domain %q: %w", rawDomain, err)
	}
	baseURL := strings.TrimSuffix(strings.TrimSpace(c.cfg.BaseURL), "/")
	if baseURL == "" {
		scheme := "https"
		if c.cfg.AllowLoopback && (domain == "localhost" || domain == "127.0.0.1" || domain == "::1") {
			scheme = "http"
		}
		baseURL = scheme + "://" + domain
	}
	if _, err := ValidateEndpointURL(baseURL, c.cfg.AllowLoopback, c.cfg.AllowPrivate); err != nil {
		return nil, fmt.Errorf("ard crawler: SSRF blocked for %q: %w", baseURL, err)
	}

	now := c.cfg.Now().UTC()
	res := &CrawlResult{
		Domain:    domain,
		Entries:   make([]CrawledEntry, 0),
		CrawledAt: now.Format(time.RFC3339),
	}

	// Discover manifest URL in ARD §5.1 priority order:
	// 1. HTTP Link header -> 2. HTML <link> -> 3. dual /.well-known/* -> 4. robots.txt Agentmap -> 5. DNS TXT
	manifestURL, method, preFetchedBody, preFetchedHdr, notMod := c.discoverManifest(ctx, domain, baseURL, prevETag, res)
	if notMod {
		res.SourceURL = manifestURL
		res.DiscoveryMethod = method
		res.ETag = prevETag
		res.NotModified = true
		return res, nil
	}

	if manifestURL != "" {
		res.SourceURL = manifestURL
		res.DiscoveryMethod = method
		var body []byte
		var hdr http.Header
		if len(preFetchedBody) > 0 {
			body = preFetchedBody
			hdr = preFetchedHdr
		} else {
			if _, err := ValidateEndpointURL(manifestURL, c.cfg.AllowLoopback, c.cfg.AllowPrivate); err != nil {
				return nil, fmt.Errorf("ard crawler: SSRF blocked for discovered manifest %q: %w", manifestURL, err)
			}
			body, hdr, err = safeFetchBytes(ctx, c.cfg.HTTPClient, manifestURL, MaxManifestBytes, prevETag)
			res.FetchedURLs++
			if errors.Is(err, errNotModified) {
				res.ETag = prevETag
				res.NotModified = true
				return res, nil
			}
			if err != nil {
				return nil, fmt.Errorf("ard crawler: fetching manifest %q: %w", manifestURL, err)
			}
		}
		if hdr != nil {
			res.ETag = strings.TrimSpace(hdr.Get("ETag"))
		}

		conf := ValidateManifest(body)
		res.Conformance = &conf

		visited := make(map[string]struct{})
		visited[normalizeCrawlURL(manifestURL)] = struct{}{}
		c.processManifestBytes(ctx, domain, manifestURL, body, 0, visited, res, now)
		return res, nil
	}

	// Optional caller-provided fallback synthesis (e.g., UCP/A2A/MCP cards).
	if c.cfg.FallbackSynthesizer != nil {
		if synth, srcURL, synthMethod := c.cfg.FallbackSynthesizer(ctx, domain, baseURL, c.cfg.HTTPClient, now); len(synth) > 0 {
			for i := range synth {
				if c.cfg.Attestor != nil && c.cfg.Attestor.Signer != nil {
					c.attachAttestation(&synth[i].Entry, domain, now)
				}
			}
			res.DiscoveryMethod = synthMethod
			res.SourceURL = srcURL
			res.Entries = synth
			return res, nil
		}
	}

	return res, fmt.Errorf("ard crawler: no ARD manifest found for %s", domain)
}

func (c *Crawler) discoverManifest(ctx context.Context, domain, baseURL, prevETag string, res *CrawlResult) (manifestURL, method string, body []byte, hdr http.Header, notMod bool) {
	// 1 & 2: Probe homepage once for HTTP Link header (priority 1) and HTML <link> (priority 2).
	homeBody, homeHdr, homeErr := safeFetchBytes(ctx, c.cfg.HTTPClient, baseURL+"/", MaxHTMLBytes, "")
	if homeErr == nil {
		res.FetchedURLs++
		if linkURL := parseARDLinkHeader(homeHdr.Values("Link")); linkURL != "" {
			return resolveRelativeURL(baseURL+"/", linkURL), "link_header", nil, nil, false
		}
		if htmlURL := parseARDHTMLLink(string(homeBody)); htmlURL != "" {
			return resolveRelativeURL(baseURL+"/", htmlURL), "html_link", nil, nil, false
		}
	}

	// 3. Well-known paths: /.well-known/ai-catalog.json then /.well-known/ard.json
	for _, candidate := range []struct {
		path   string
		method string
	}{
		{WellKnownAICatalogPath, "well_known_ai_catalog"},
		{WellKnownARDPath, "well_known_ard"},
	} {
		target := baseURL + candidate.path
		b, h, err := safeFetchBytes(ctx, c.cfg.HTTPClient, target, MaxManifestBytes, prevETag)
		res.FetchedURLs++
		if errors.Is(err, errNotModified) {
			return target, candidate.method, nil, h, true
		}
		if err == nil && len(b) > 0 {
			return target, candidate.method, b, h, false
		}
	}

	// 4. robots.txt Agentmap:
	robotsURL := baseURL + "/robots.txt"
	if rb, _, err := safeFetchBytes(ctx, c.cfg.HTTPClient, robotsURL, MaxHTMLBytes, ""); err == nil {
		res.FetchedURLs++
		if agentMap := parseRobotsAgentmap(string(rb)); agentMap != "" {
			return resolveRelativeURL(robotsURL, agentMap), "robots_agentmap", nil, nil, false
		}
	}

	// 5. DNS TXT _catalog._agents.<domain>
	if txts, err := c.cfg.TXTLookup(ctx, "_catalog._agents."+domain); err == nil {
		for _, txt := range txts {
			if u := parseARDDNSTXT(txt); u != "" {
				return resolveRelativeURL(baseURL+"/", u), "dns_txt", nil, nil, false
			}
		}
	}
	return "", "", nil, nil, false
}

func (c *Crawler) processManifestBytes(ctx context.Context, originDomain, manifestURL string, body []byte, depth int, visited map[string]struct{}, res *CrawlResult, now time.Time) {
	if depth > res.DepthReached {
		res.DepthReached = depth
	}
	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("invalid manifest JSON at %s: %v", manifestURL, err))
		return
	}

	for _, entry := range m.Entries {
		// Nested application/ai-catalog+json traversal (§5.2).
		if strings.EqualFold(entry.Type, MediaTypeAICatalog) && strings.TrimSpace(entry.URL) != "" {
			subURL := resolveRelativeURL(manifestURL, strings.TrimSpace(entry.URL))
			normSub := normalizeCrawlURL(subURL)
			if _, seen := visited[normSub]; seen {
				res.Warnings = append(res.Warnings, fmt.Sprintf("cycle detected skipping sub-catalog %s", subURL))
				continue
			}
			if depth >= MaxSubCatalogDepth {
				res.Warnings = append(res.Warnings, fmt.Sprintf("max sub-catalog depth %d reached skipping %s", MaxSubCatalogDepth, subURL))
				continue
			}
			if _, err := ValidateEndpointURL(subURL, c.cfg.AllowLoopback, c.cfg.AllowPrivate); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("SSRF blocked sub-catalog %s: %v", subURL, err))
				continue
			}
			visited[normSub] = struct{}{}
			subBody, _, err := safeFetchBytes(ctx, c.cfg.HTTPClient, subURL, MaxManifestBytes, "")
			res.FetchedURLs++
			if err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("failed fetching sub-catalog %s: %v", subURL, err))
				continue
			}
			c.processManifestBytes(ctx, originDomain, subURL, subBody, depth+1, visited, res, now)
			continue
		}

		// Verify trust and §4.5.1 exact-domain authority binding.
		originHost := originDomain
		if u, err := url.Parse(manifestURL); err == nil && u.Hostname() != "" {
			if h, hErr := NormalizePublisherHost(u.Hostname()); hErr == nil {
				originHost = h
			}
		}
		tr := VerifyEntryTrustWithOptions(ctx, entry, TrustVerifyOptions{
			HTTPClient:    c.cfg.HTTPClient,
			AllowLoopback: c.cfg.AllowLoopback,
			AllowPrivate:  c.cfg.AllowPrivate,
			OriginHost:    originHost,
			Now:           now,
		})
		if tr.Squatted {
			res.RejectedURNs = append(res.RejectedURNs, entry.Identifier)
			res.Warnings = append(res.Warnings, fmt.Sprintf("rejected squatted URN %q hosted on %q (§4.5.1)", entry.Identifier, originHost))
			continue
		}
		// Ensure origin domain itself verifies publisher domain when entry URN matches originHost
		// even if did:web wasn't fetched cleanly, wait: PublisherVerified stays false unless cryptographically verified!
		if c.cfg.Attestor != nil && c.cfg.Attestor.Signer != nil {
			c.attachAttestation(&entry, originDomain, now)
		}
		res.Entries = append(res.Entries, CrawledEntry{
			Entry: entry,
			Trust: tr,
		})
	}
}

func (c *Crawler) attachAttestation(e *Entry, domain string, now time.Time) {
	cfg := c.cfg.Attestor
	if cfg == nil || cfg.Signer == nil || strings.TrimSpace(cfg.DID) == "" || strings.TrimSpace(cfg.AttestationType) == "" {
		return
	}
	uri := ""
	if cfg.AttestationURI != nil {
		uri = cfg.AttestationURI(domain)
	}
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	schemaID := strings.TrimSpace(cfg.TrustSchemaID)
	var trustSchema *TrustSchema
	if schemaID != "" {
		trustSchema = &TrustSchema{
			Identifier:          schemaID,
			Version:             "1.0",
			VerificationMethods: []string{cfg.DID},
		}
	}
	tm := TrustManifest{
		Contributor: cfg.DID,
		Subject: &TrustSubject{
			Identifier: e.Identifier,
			Type:       e.Type,
			URL:        e.URL,
			Version:    e.Version,
		},
		TrustSchema: trustSchema,
		Attestations: []TrustAttestation{
			{
				Type:        cfg.AttestationType,
				URI:         uri,
				Description: cfg.Description,
			},
		},
	}
	kid := cfg.KeyID
	if kid == "" {
		kid = cfg.DID + "#attest-k1"
	}
	if err := SignTrustManifest(cfg.Signer, kid, &tm, now, ttl); err == nil {
		e.TrustManifests = append(e.TrustManifests, tm)
	}
}

var (
	linkRelRE  = regexp.MustCompile(`(?i)\brel\s*=\s*"?(?:[^"]*\b)?(ai-catalog|ard)\b[^"]*"?`)
	linkHrefRE = regexp.MustCompile(`<([^>]+)>`)
	htmlLinkRE = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	htmlAttrRE = regexp.MustCompile(`(?i)\b(rel|href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	dnsURLRE   = regexp.MustCompile(`(?i)\burl\s*=\s*([^\s;]+)`)
)

func parseARDLinkHeader(headers []string) string {
	for _, h := range headers {
		for _, part := range strings.Split(h, ",") {
			if !linkRelRE.MatchString(part) {
				continue
			}
			if m := linkHrefRE.FindStringSubmatch(part); len(m) == 2 {
				return strings.TrimSpace(m[1])
			}
		}
	}
	return ""
}

func parseARDHTMLLink(html string) string {
	for _, tag := range htmlLinkRE.FindAllString(html, 64) {
		var relVal, hrefVal string
		for _, m := range htmlAttrRE.FindAllStringSubmatch(tag, -1) {
			name := strings.ToLower(m[1])
			val := m[2]
			if val == "" {
				val = m[3]
			}
			if val == "" {
				val = m[4]
			}
			switch name {
			case "rel":
				relVal = strings.ToLower(val)
			case "href":
				hrefVal = strings.TrimSpace(val)
			}
		}
		if hrefVal == "" {
			continue
		}
		for _, tok := range strings.Fields(relVal) {
			if tok == "ai-catalog" || tok == "ard" {
				return hrefVal
			}
		}
	}
	return ""
}

func parseRobotsAgentmap(robots string) string {
	for _, line := range strings.Split(robots, "\n") {
		trimmed := strings.TrimSpace(line)
		if idx := strings.IndexByte(trimmed, '#'); idx >= 0 {
			trimmed = strings.TrimSpace(trimmed[:idx])
		}
		if len(trimmed) < len("agentmap:") {
			continue
		}
		if strings.EqualFold(trimmed[:len("agentmap:")], "agentmap:") {
			target := strings.TrimSpace(trimmed[len("agentmap:"):])
			if target != "" {
				return target
			}
		}
	}
	return ""
}

func parseARDDNSTXT(txt string) string {
	s := strings.TrimSpace(txt)
	if m := dnsURLRE.FindStringSubmatch(s); len(m) == 2 {
		return strings.Trim(strings.TrimSpace(m[1]), `"'`)
	}
	if strings.HasPrefix(strings.ToLower(s), "https://") || strings.HasPrefix(strings.ToLower(s), "http://") {
		return s
	}
	return ""
}

func resolveRelativeURL(baseStr, refStr string) string {
	base, err := url.Parse(baseStr)
	if err != nil {
		return refStr
	}
	ref, err := url.Parse(refStr)
	if err != nil {
		return refStr
	}
	return base.ResolveReference(ref).String()
}

func normalizeCrawlURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return strings.TrimSpace(raw)
	}
	u.Fragment = ""
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return u.String()
}
