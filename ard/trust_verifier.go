package ard

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	// MaxManifestBytes caps fetched manifests, DID docs, and cards at 2 MiB.
	MaxManifestBytes = 2 << 20
	// MaxHTMLBytes caps homepage HTML scanning for <link rel="ai-catalog|ard">.
	MaxHTMLBytes = 512 << 10
)

// TrustVerificationResult summarizes cryptographic and §4.5.1 authority binding
// verification across an Entry's trustManifests[].
type TrustVerificationResult struct {
	PublisherDomain      string   `json:"publisherDomain,omitempty"`
	PublisherVerified    bool     `json:"publisherVerified"`
	ThirdPartyVerified   bool     `json:"thirdPartyVerified"`
	Squatted             bool     `json:"squatted"`
	VerifiedContributors []string `json:"verifiedContributors,omitempty"`
	VerifiedAttestations []string `json:"verifiedAttestations,omitempty"`
	Issues               []string `json:"issues,omitempty"`
}

// TrustVerifyOptions configures SSRF boundaries and clock for VerifyEntryTrust.
type TrustVerifyOptions struct {
	HTTPClient    *http.Client
	AllowLoopback bool
	AllowPrivate  bool
	OriginHost    string
	Now           time.Time
}

// VerifyEntryTrust enforces ARD §4.5.1 exact ASCII A-label domain authority
// binding and cryptographically verifies every trustManifest JWS against the
// contributor's resolved did:web document.
func VerifyEntryTrust(ctx context.Context, entry Entry, httpClient *http.Client, now time.Time) TrustVerificationResult {
	return VerifyEntryTrustWithOptions(ctx, entry, TrustVerifyOptions{
		HTTPClient: httpClient,
		Now:        now,
	})
}

// VerifyEntryTrustWithOptions is the full-option form of VerifyEntryTrust.
func VerifyEntryTrustWithOptions(ctx context.Context, entry Entry, opts TrustVerifyOptions) TrustVerificationResult {
	res := TrustVerificationResult{}
	pub, _, _, hasURN := ParseURN(entry.Identifier)
	if hasURN {
		res.PublisherDomain = pub
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	client := opts.HTTPClient
	if client == nil {
		client = NewSafeHTTPClient(5*time.Second, opts.AllowLoopback, opts.AllowPrivate)
	}
	originNorm := ""
	if opts.OriginHost != "" {
		if h, err := NormalizePublisherHost(opts.OriginHost); err == nil {
			originNorm = h
		}
	}

	seenContrib := make(map[string]struct{})
	seenAtt := make(map[string]struct{})
	attemptedPublisherClaim := false

	for i, tm := range entry.TrustManifests {
		contrib := strings.TrimSpace(tm.Contributor)
		if contrib == "" {
			res.Issues = append(res.Issues, fmt.Sprintf("trustManifests[%d]: missing contributor", i))
			continue
		}
		if tm.Signature == nil {
			res.Issues = append(res.Issues, fmt.Sprintf("trustManifests[%d]: missing signature", i))
			continue
		}
		if tm.Signature.Signer != tm.Contributor {
			res.Issues = append(res.Issues, fmt.Sprintf("trustManifests[%d]: signature.signer %q != contributor %q (§4.5.1)", i, tm.Signature.Signer, tm.Contributor))
			continue
		}
		isPubMatch := hasURN && ContributorMatchesPublisher(contrib, pub)
		if !isPubMatch && hasURN {
			// Check whether the manifest claims subject identity owned by another publisher without authority.
			if tm.Subject != nil && tm.Subject.Identifier == entry.Identifier && originNorm != "" && originNorm != pub {
				attemptedPublisherClaim = true
			}
		}

		didURL, err := resolveDIDWebURL(contrib, opts.AllowLoopback)
		if err != nil {
			res.Issues = append(res.Issues, fmt.Sprintf("trustManifests[%d]: %v", i, err))
			continue
		}
		if _, err := ValidateEndpointURL(didURL, opts.AllowLoopback, opts.AllowPrivate); err != nil {
			res.Issues = append(res.Issues, fmt.Sprintf("trustManifests[%d]: SSRF blocked for %s: %v", i, didURL, err))
			continue
		}
		body, _, err := safeFetchBytes(ctx, client, didURL, MaxManifestBytes, "")
		if err != nil {
			res.Issues = append(res.Issues, fmt.Sprintf("trustManifests[%d]: fetching %s failed: %v", i, didURL, err))
			continue
		}
		var doc DIDDocument
		if err := json.Unmarshal(body, &doc); err != nil {
			res.Issues = append(res.Issues, fmt.Sprintf("trustManifests[%d]: invalid DID document at %s: %v", i, didURL, err))
			continue
		}
		if doc.ID != contrib {
			res.Issues = append(res.Issues, fmt.Sprintf("trustManifests[%d]: DID document id %q != contributor %q", i, doc.ID, contrib))
			continue
		}

		kid := extractJWSKid(tm.Signature.JWS)
		candidates := matchingDIDPublicKeys(doc, kid)
		if len(candidates) == 0 {
			res.Issues = append(res.Issues, fmt.Sprintf("trustManifests[%d]: no matching JsonWebKey2020 found in %s", i, didURL))
			continue
		}

		var verifyErr error
		verified := false
		for _, pk := range candidates {
			err := VerifyTrustManifest(tm, pk, now)
			if err == nil {
				verified = true
				break
			}
			verifyErr = err
		}
		if !verified {
			res.Issues = append(res.Issues, fmt.Sprintf("trustManifests[%d]: signature verification failed: %v", i, verifyErr))
			continue
		}

		if _, ok := seenContrib[contrib]; !ok {
			seenContrib[contrib] = struct{}{}
			res.VerifiedContributors = append(res.VerifiedContributors, contrib)
		}
		for _, att := range tm.Attestations {
			if t := strings.TrimSpace(att.Type); t != "" {
				if _, ok := seenAtt[t]; !ok {
					seenAtt[t] = struct{}{}
					res.VerifiedAttestations = append(res.VerifiedAttestations, t)
				}
			}
		}
		if isPubMatch {
			res.PublisherVerified = true
		} else {
			res.ThirdPartyVerified = true
		}
	}

	// §4.5.1 anti-squatting: entry hosted on a different origin without a verified
	// publisher-domain signature is flagged squatted.
	if hasURN && originNorm != "" && originNorm != pub && !res.PublisherVerified {
		res.Squatted = true
		res.Issues = append(res.Issues, fmt.Sprintf("§4.5.1 authority mismatch: origin %q is not %q and no verified publisher trustManifest was found", originNorm, pub))
	} else if attemptedPublisherClaim && !res.PublisherVerified {
		res.Squatted = true
	}

	slices.Sort(res.VerifiedContributors)
	slices.Sort(res.VerifiedAttestations)
	return res
}

func resolveDIDWebURL(did string, allowLoopback bool) (string, error) {
	if !strings.HasPrefix(did, "did:web:") {
		return "", fmt.Errorf("unsupported contributor DID method %q (expected did:web)", did)
	}
	rest := strings.TrimPrefix(did, "did:web:")
	parts := strings.Split(rest, ":")
	if len(parts) == 0 || parts[0] == "" {
		return "", fmt.Errorf("invalid did:web identifier %q", did)
	}
	hostPart, err := url.PathUnescape(parts[0])
	if err != nil {
		return "", fmt.Errorf("invalid percent-encoding in did:web host %q: %w", parts[0], err)
	}
	hostOnly := hostPart
	if h, _, splitErr := net.SplitHostPort(hostPart); splitErr == nil {
		hostOnly = h
	}
	scheme := "https"
	if allowLoopback && (strings.EqualFold(hostOnly, "localhost") || hostOnly == "127.0.0.1" || hostOnly == "::1") {
		scheme = "http"
	}
	if len(parts) == 1 {
		return fmt.Sprintf("%s://%s/.well-known/did.json", scheme, hostPart), nil
	}
	pathSegs := make([]string, 0, len(parts)-1)
	for _, seg := range parts[1:] {
		if seg == "" || strings.Contains(seg, "..") || strings.Contains(seg, "/") {
			return "", fmt.Errorf("invalid path segment %q in did:web %q", seg, did)
		}
		pathSegs = append(pathSegs, url.PathEscape(seg))
	}
	return fmt.Sprintf("%s://%s/%s/did.json", scheme, hostPart, strings.Join(pathSegs, "/")), nil
}

func extractJWSKid(jws string) string {
	parts := strings.Split(strings.TrimSpace(jws), ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ""
	}
	var hdr struct {
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return ""
	}
	return strings.TrimSpace(hdr.Kid)
}

func matchingDIDPublicKeys(doc DIDDocument, kid string) []crypto.PublicKey {
	var out []crypto.PublicKey
	for _, vm := range doc.VerificationMethod {
		if vm.Type != "JsonWebKey2020" || len(vm.PublicKeyJWK) == 0 {
			continue
		}
		if kid != "" && vm.ID != kid && !strings.HasSuffix(vm.ID, "#"+kid) {
			continue
		}
		pk, err := ECPublicKeyFromJWK(vm.PublicKeyJWK)
		if err != nil {
			continue
		}
		out = append(out, pk)
	}
	return out
}

// PreflightCheck represents a single readiness probe result for a domain.
type PreflightCheck struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Status      string `json:"status"` // "pass" | "warn" | "fail"
	URL         string `json:"url,omitempty"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

// DomainPreflightReport is returned by GET/POST /ard/v1/preflight and the
// preflight(domain) MCP tool, and rendered on buyrail.ai/ard-check.
type DomainPreflightReport struct {
	Domain           string                  `json:"domain"`
	BaseURL          string                  `json:"baseUrl"`
	ReadinessScore   int                     `json:"readinessScore"`
	Grade            string                  `json:"grade"`
	DiscoveryMethod  string                  `json:"discoveryMethod,omitempty"`
	Checks           []PreflightCheck        `json:"checks"`
	Conformance      *ConformanceReport      `json:"conformance,omitempty"`
	TrustSummary     TrustVerificationResult `json:"trustSummary"`
	RemediationSteps []string                `json:"remediationSteps"`
	CheckedAt        string                  `json:"checkedAt"`
}

// PreflightProbe defines an optional vertical-specific probe (e.g. UCP profile)
// plugged into PreflightDomain.
type PreflightProbe struct {
	MaxPoints int
	Run       func(ctx context.Context, baseURL string, client *http.Client) (PreflightCheck, int)
}

// PreflightOptions configures PreflightDomain.
type PreflightOptions struct {
	HTTPClient    *http.Client
	TXTLookup     func(ctx context.Context, name string) ([]string, error)
	AllowLoopback bool
	AllowPrivate  bool
	BaseURL       string // optional test override (e.g. httptest server URL)
	ExtraProbes   []PreflightProbe
	Now           time.Time
}

// PreflightDomain probes a merchant's UCP, A2A, MCP, ARD v1.0, did:web,
// robots.txt, Link header, and DNS TXT readiness surfaces.
func PreflightDomain(ctx context.Context, rawDomain string, opts PreflightOptions) (*DomainPreflightReport, error) {
	domain, err := NormalizePublisherHost(rawDomain)
	if err != nil {
		return nil, fmt.Errorf("invalid domain %q: %w", rawDomain, err)
	}
	baseURL := strings.TrimSuffix(strings.TrimSpace(opts.BaseURL), "/")
	if baseURL == "" {
		scheme := "https"
		if opts.AllowLoopback && (domain == "localhost" || domain == "127.0.0.1" || domain == "::1") {
			scheme = "http"
		}
		baseURL = scheme + "://" + domain
	}
	if _, err := ValidateEndpointURL(baseURL, opts.AllowLoopback, opts.AllowPrivate); err != nil {
		return nil, fmt.Errorf("SSRF check failed for %q: %w", baseURL, err)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	client := opts.HTTPClient
	if client == nil {
		client = NewSafeHTTPClient(6*time.Second, opts.AllowLoopback, opts.AllowPrivate)
	}
	txtLookup := opts.TXTLookup
	if txtLookup == nil {
		txtLookup = net.DefaultResolver.LookupTXT
	}

	report := &DomainPreflightReport{
		Domain:           domain,
		BaseURL:          baseURL,
		Checks:           make([]PreflightCheck, 0, 8),
		RemediationSteps: make([]string, 0),
		CheckedAt:        now.Format(time.RFC3339),
	}
	score := 0

	// Probe homepage for HTTP Link header (rel="ai-catalog" / rel="ard").
	_, homeHdr, _ := safeFetchBytes(ctx, client, baseURL+"/", MaxHTMLBytes, "")

	// 1. A2A Agent Card (/.well-known/agent-card.json) — 20 points
	a2aURL := baseURL + "/.well-known/agent-card.json"
	a2aBody, _, a2aErr := safeFetchBytes(ctx, client, a2aURL, MaxManifestBytes, "")
	if a2aErr != nil {
		report.Checks = append(report.Checks, PreflightCheck{
			ID:          "a2a_agent_card",
			Label:       "A2A Agent Card",
			Status:      "fail",
			URL:         a2aURL,
			Detail:      "No A2A Agent Card found at /.well-known/agent-card.json",
			Remediation: "Publish an A2A Agent Card at /.well-known/agent-card.json declaring name, url, and skills.",
		})
	} else {
		var card map[string]any
		if json.Unmarshal(a2aBody, &card) == nil && stringField(card, "name") != "" && stringField(card, "url") != "" {
			score += 20
			report.Checks = append(report.Checks, PreflightCheck{
				ID:     "a2a_agent_card",
				Label:  "A2A Agent Card",
				Status: "pass",
				URL:    a2aURL,
				Detail: fmt.Sprintf("A2A Agent Card valid (%s)", stringField(card, "name")),
			})
		} else {
			score += 6
			report.Checks = append(report.Checks, PreflightCheck{
				ID:          "a2a_agent_card",
				Label:       "A2A Agent Card",
				Status:      "warn",
				URL:         a2aURL,
				Detail:      "Agent Card JSON is missing required name or url fields",
				Remediation: "Include both 'name' and 'url' in /.well-known/agent-card.json.",
			})
		}
	}

	// 2. MCP Server Card (/.well-known/mcp-server-card.json) — 20 points
	mcpURL := baseURL + WellKnownMCPServerCardPath
	mcpBody, _, mcpErr := safeFetchBytes(ctx, client, mcpURL, MaxManifestBytes, "")
	if mcpErr != nil {
		report.Checks = append(report.Checks, PreflightCheck{
			ID:          "mcp_server_card",
			Label:       "MCP Server Card",
			Status:      "fail",
			URL:         mcpURL,
			Detail:      "No MCP Server Card found at /.well-known/mcp-server-card.json",
			Remediation: "Publish a SEP-1649 MCP Server Card listing your merchant MCP endpoint and tools.",
		})
	} else {
		var card map[string]any
		if json.Unmarshal(mcpBody, &card) == nil && (stringField(card, "endpoint") != "" || stringField(card, "name") != "") {
			score += 20
			report.Checks = append(report.Checks, PreflightCheck{
				ID:     "mcp_server_card",
				Label:  "MCP Server Card",
				Status: "pass",
				URL:    mcpURL,
				Detail: "MCP Server Card valid",
			})
		} else {
			score += 5
			report.Checks = append(report.Checks, PreflightCheck{
				ID:          "mcp_server_card",
				Label:       "MCP Server Card",
				Status:      "warn",
				URL:         mcpURL,
				Detail:      "MCP Server Card JSON is missing name or endpoint",
				Remediation: "Include server name, transport, endpoint, and tools in /.well-known/mcp-server-card.json.",
			})
		}
	}

	// 4. Dual ARD v1.0 manifests (/.well-known/ai-catalog.json & /ard.json) — 25 points
	aiCatURL := baseURL + WellKnownAICatalogPath
	ardURL := baseURL + WellKnownARDPath
	aiCatBody, _, aiCatErr := safeFetchBytes(ctx, client, aiCatURL, MaxManifestBytes, "")
	ardBody, _, ardErr := safeFetchBytes(ctx, client, ardURL, MaxManifestBytes, "")

	var activeManifest []byte
	switch {
	case aiCatErr == nil && ardErr == nil:
		activeManifest = aiCatBody
		report.DiscoveryMethod = "well_known_ai_catalog"
		if bytes.Equal(aiCatBody, ardBody) {
			score += 10
			report.Checks = append(report.Checks, PreflightCheck{
				ID:     "ard_dual_well_known",
				Label:  "ARD Dual Well-Known",
				Status: "pass",
				URL:    aiCatURL,
				Detail: "Both /.well-known/ai-catalog.json and /.well-known/ard.json are byte-identical",
			})
		} else {
			score += 6
			report.Checks = append(report.Checks, PreflightCheck{
				ID:          "ard_dual_well_known",
				Label:       "ARD Dual Well-Known",
				Status:      "warn",
				URL:         aiCatURL,
				Detail:      "Both well-known ARD paths exist but their bytes differ",
				Remediation: "Serve RFC 8785 JCS canonicalized byte-identical responses at both paths.",
			})
		}
	case aiCatErr == nil:
		activeManifest = aiCatBody
		report.DiscoveryMethod = "well_known_ai_catalog"
		score += 5
		report.Checks = append(report.Checks, PreflightCheck{
			ID:          "ard_dual_well_known",
			Label:       "ARD Dual Well-Known",
			Status:      "warn",
			URL:         aiCatURL,
			Detail:      "/.well-known/ai-catalog.json exists, but legacy alias /.well-known/ard.json is missing",
			Remediation: "Serve the identical canonical manifest at /.well-known/ard.json as well.",
		})
	case ardErr == nil:
		activeManifest = ardBody
		report.DiscoveryMethod = "well_known_ard"
		score += 5
		report.Checks = append(report.Checks, PreflightCheck{
			ID:          "ard_dual_well_known",
			Label:       "ARD Dual Well-Known",
			Status:      "warn",
			URL:         ardURL,
			Detail:      "/.well-known/ard.json exists, but primary /.well-known/ai-catalog.json is missing",
			Remediation: "Serve the identical canonical manifest at /.well-known/ai-catalog.json.",
		})
	default:
		report.Checks = append(report.Checks, PreflightCheck{
			ID:          "ard_dual_well_known",
			Label:       "ARD Dual Well-Known",
			Status:      "fail",
			URL:         aiCatURL,
			Detail:      "Neither /.well-known/ai-catalog.json nor /.well-known/ard.json was found",
			Remediation: "Publish an ARD v1.0 catalog at /.well-known/ai-catalog.json and /.well-known/ard.json.",
		})
	}

	if len(activeManifest) > 0 {
		conf := ValidateManifest(activeManifest)
		report.Conformance = &conf
		if conf.Valid {
			score += 20
			status := "pass"
			detail := fmt.Sprintf("ARD v1.0 manifest valid (%d warnings)", conf.WarningCount)
			if conf.WarningCount > 0 {
				status = "warn"
			}
			report.Checks = append(report.Checks, PreflightCheck{
				ID:     "ard_conformance",
				Label:  "ARD v1.0 Conformance",
				Status: status,
				URL:    aiCatURL,
				Detail: detail,
			})
		} else {
			score += 4
			report.Checks = append(report.Checks, PreflightCheck{
				ID:          "ard_conformance",
				Label:       "ARD v1.0 Conformance",
				Status:      "fail",
				URL:         aiCatURL,
				Detail:      fmt.Sprintf("Manifest has %d conformance error(s)", conf.ErrorCount),
				Remediation: "Fix RFC 8785 JCS, URN identifier, closed trustManifest schema, and mutually exclusive url/data errors.",
			})
		}
		// Verify trust on the first manifest entry (or aggregate across entries).
		var m Manifest
		if json.Unmarshal(activeManifest, &m) == nil && len(m.Entries) > 0 {
			agg := TrustVerificationResult{PublisherDomain: domain}
			allPubVerified := true
			for _, e := range m.Entries {
				tr := VerifyEntryTrustWithOptions(ctx, e, TrustVerifyOptions{
					HTTPClient:    client,
					AllowLoopback: opts.AllowLoopback,
					AllowPrivate:  opts.AllowPrivate,
					OriginHost:    domain,
					Now:           now,
				})
				if !tr.PublisherVerified {
					allPubVerified = false
				}
				if tr.ThirdPartyVerified {
					agg.ThirdPartyVerified = true
				}
				if tr.Squatted {
					agg.Squatted = true
				}
				agg.VerifiedContributors = appendUniqueStrings(agg.VerifiedContributors, tr.VerifiedContributors...)
				agg.VerifiedAttestations = appendUniqueStrings(agg.VerifiedAttestations, tr.VerifiedAttestations...)
				agg.Issues = append(agg.Issues, tr.Issues...)
			}
			agg.PublisherVerified = allPubVerified && !agg.Squatted
			report.TrustSummary = agg
		}
	}

	// 5. DID Document (/.well-known/did.json) & Trust Verification — 15 points
	didURL := baseURL + WellKnownDIDPath
	didBody, _, didErr := safeFetchBytes(ctx, client, didURL, MaxManifestBytes, "")
	if didErr != nil {
		report.Checks = append(report.Checks, PreflightCheck{
			ID:          "did_web",
			Label:       "did:web Key Document",
			Status:      "fail",
			URL:         didURL,
			Detail:      "No W3C did:web document found at /.well-known/did.json",
			Remediation: "Publish /.well-known/did.json with JsonWebKey2020 verification methods to anchor trustManifest signatures.",
		})
	} else {
		var didDoc DIDDocument
		if json.Unmarshal(didBody, &didDoc) == nil && strings.HasPrefix(didDoc.ID, "did:web:") && len(didDoc.VerificationMethod) > 0 {
			pts := 15
			status := "pass"
			detail := fmt.Sprintf("did:web document valid (%s, %d key(s))", didDoc.ID, len(didDoc.VerificationMethod))
			switch {
			case report.TrustSummary.PublisherVerified:
				pts = 20
				detail += " — trustManifests verified"
			case len(activeManifest) > 0 && report.TrustSummary.Squatted:
				pts = 0
				status = "fail"
				detail = "did:web present, but manifest contains squatted or unverified publisher URNs (§4.5.1)"
			case len(activeManifest) > 0:
				status = "warn"
				detail += " — no verified publisher trustManifest signature found"
			}
			score += pts
			report.Checks = append(report.Checks, PreflightCheck{
				ID:     "did_web",
				Label:  "did:web Key Document",
				Status: status,
				URL:    didURL,
				Detail: detail,
			})
		} else {
			score += 3
			report.Checks = append(report.Checks, PreflightCheck{
				ID:          "did_web",
				Label:       "did:web Key Document",
				Status:      "warn",
				URL:         didURL,
				Detail:      "/.well-known/did.json is missing did:web id or verificationMethod entries",
				Remediation: "Populate id (did:web:<domain>) and at least one JsonWebKey2020 verificationMethod.",
			})
		}
	}

	// 6. robots.txt Agentmap + DNS TXT _catalog._agents + Link header — 10 points
	robotsURL := baseURL + "/robots.txt"
	hasAgentmap := false
	if robotsBody, _, rErr := safeFetchBytes(ctx, client, robotsURL, MaxHTMLBytes, ""); rErr == nil {
		if parseRobotsAgentmap(string(robotsBody)) != "" {
			hasAgentmap = true
		}
	}
	hasLinkHeader := parseARDLinkHeader(homeHdr.Values("Link")) != ""
	hasDNSTXT := false
	if txts, tErr := txtLookup(ctx, "_catalog._agents."+domain); tErr == nil {
		for _, txt := range txts {
			if parseARDDNSTXT(txt) != "" {
				hasDNSTXT = true
				break
			}
		}
	}

	auxPts := 0
	if hasAgentmap {
		auxPts += 5
		report.Checks = append(report.Checks, PreflightCheck{
			ID:     "robots_agentmap",
			Label:  "robots.txt Agentmap",
			Status: "pass",
			URL:    robotsURL,
			Detail: "Agentmap directive points crawlers to an ARD manifest",
		})
	} else {
		report.Checks = append(report.Checks, PreflightCheck{
			ID:          "robots_agentmap",
			Label:       "robots.txt Agentmap",
			Status:      "warn",
			URL:         robotsURL,
			Detail:      "No Agentmap: directive found in robots.txt",
			Remediation: fmt.Sprintf("Add 'Agentmap: https://%s/.well-known/ai-catalog.json' to /robots.txt.", domain),
		})
	}
	if hasDNSTXT || hasLinkHeader {
		auxPts += 5
		detail := "DNS TXT _catalog._agents record found"
		if !hasDNSTXT && hasLinkHeader {
			detail = "HTTP Link rel=ai-catalog/ard header advertised"
		}
		report.Checks = append(report.Checks, PreflightCheck{
			ID:     "dns_and_link_discovery",
			Label:  "DNS TXT / Link Discovery",
			Status: "pass",
			Detail: detail,
		})
	} else {
		report.Checks = append(report.Checks, PreflightCheck{
			ID:          "dns_and_link_discovery",
			Label:       "DNS TXT / Link Discovery",
			Status:      "warn",
			Detail:      "Neither DNS TXT _catalog._agents nor HTTP Link rel=ai-catalog header detected",
			Remediation: fmt.Sprintf("Publish TXT record _catalog._agents.%s or HTTP Link: <https://%s/.well-known/ai-catalog.json>; rel=\"ai-catalog\".", domain, domain),
		})
	}
	score += auxPts
	maxScore := 100
	for _, probe := range opts.ExtraProbes {
		if probe.Run == nil {
			continue
		}
		chk, earned := probe.Run(ctx, baseURL, client)
		report.Checks = append(report.Checks, chk)
		score += earned
		maxScore += max(probe.MaxPoints, 0)
	}
	if maxScore > 100 && maxScore > 0 {
		score = (score * 100) / maxScore
	}
	if score > 100 {
		score = 100
	}

	for _, c := range report.Checks {
		if c.Remediation != "" {
			report.RemediationSteps = append(report.RemediationSteps, c.Remediation)
		}
	}
	report.ReadinessScore = score
	report.Grade = readinessGrade(score)
	return report, nil
}

func readinessGrade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "F"
	}
}

func stringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func appendUniqueStrings(dst []string, items ...string) []string {
	for _, it := range items {
		if it == "" || slices.Contains(dst, it) {
			continue
		}
		dst = append(dst, it)
	}
	return dst
}

// SafeFetchBytes fetches targetURL with a strict byte cap and optional If-None-Match.
func SafeFetchBytes(ctx context.Context, client *http.Client, targetURL string, maxBytes int64, ifNoneMatch string) ([]byte, http.Header, error) {
	return safeFetchBytes(ctx, client, targetURL, maxBytes, ifNoneMatch)
}

func safeFetchBytes(ctx context.Context, client *http.Client, targetURL string, maxBytes int64, ifNoneMatch string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "ARD-Go-SDK/1.0 (+https://ard.abcubed3.dev)")
	req.Header.Set("Accept", "application/ai-catalog+json, application/json, text/html, text/plain;q=0.8, */*;q=0.5")
	if strings.TrimSpace(ifNoneMatch) != "" {
		req.Header.Set("If-None-Match", strings.TrimSpace(ifNoneMatch))
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotModified {
		return nil, resp.Header, errNotModified
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.Header, fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	limited := io.LimitReader(resp.Body, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, resp.Header, err
	}
	if int64(len(data)) > maxBytes {
		return nil, resp.Header, fmt.Errorf("response from %s exceeds %d bytes cap", targetURL, maxBytes)
	}
	return data, resp.Header, nil
}

var errNotModified = fmt.Errorf("not modified")
