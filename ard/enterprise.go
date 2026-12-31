package ard

import (
	"context"
	"maps"
	"slices"
	"strings"
)

// TaxonomyTerm defines a single indexed or facetable term inside an enterprise
// JSON-LD vocabulary (e.g., UNSPSC classification, ERP vendor tier, SOC2/ESG tags).
type TaxonomyTerm struct {
	IRI         string `json:"@id"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
	Facetable   bool   `json:"facetable"`
}

// OrgTaxonomy defines an organization's custom JSON-LD @context namespaces and
// term metadata for private/hybrid ARD registries.
type OrgTaxonomy struct {
	Namespaces map[string]string       `json:"namespaces,omitempty"` // prefix -> namespace IRI
	Terms      map[string]TaxonomyTerm `json:"terms,omitempty"`      // prefixed term -> metadata
}

// ContextDocument builds a JSON-LD @context document exposing the organization's
// custom namespaces.
func (t OrgTaxonomy) ContextDocument() map[string]any {
	ctx := make(map[string]any, len(t.Namespaces))
	for prefix, iri := range t.Namespaces {
		p := strings.TrimSpace(prefix)
		u := strings.TrimSpace(iri)
		if p != "" && u != "" {
			ctx[p] = u
		}
	}
	return map[string]any{
		"@context": ctx,
		"terms":    t.Terms,
	}
}

// HybridRule configures a single ordered source evaluation rule inside a HybridPolicy.
type HybridRule struct {
	Source                   string         `json:"source"`         // "private" | "public" | "peer"
	Mode                     string         `json:"mode,omitempty"` // "auto" | "referrals"
	PeerURL                  string         `json:"peerUrl,omitempty"`
	RequiredAttestations     []string       `json:"requiredAttestations,omitempty"`
	RequirePublisherVerified bool           `json:"requirePublisherVerified,omitempty"`
	MaxSpendMinor            *int64         `json:"maxSpendMinor,omitempty"`
	Currency                 string         `json:"currency,omitempty"`
	ExtraFilter              map[string]any `json:"extraFilter,omitempty"`
	MinLocalResults          int            `json:"minLocalResults,omitempty"`
}

// HybridPolicy governs ordered private/public/peer federation and governance
// guardrails (attestation and spend filters) for an enterprise ARD registry.
type HybridPolicy struct {
	DefaultMode          string       `json:"defaultMode"` // "private_only" | "hybrid"
	Rules                []HybridRule `json:"rules,omitempty"`
	DefaultMaxSpendMinor *int64       `json:"defaultMaxSpendMinor,omitempty"`
	DefaultCurrency      string       `json:"defaultCurrency,omitempty"`
}

// EntryHasAttestation reports whether entry carries a TrustManifest attestation
// matching attType (case-insensitive) or a pre-verified extension marker.
func EntryHasAttestation(entry Entry, attType string) bool {
	want := strings.TrimSpace(attType)
	if want == "" {
		return true
	}
	for _, tm := range entry.TrustManifests {
		for _, att := range tm.Attestations {
			if strings.EqualFold(strings.TrimSpace(att.Type), want) {
				return true
			}
		}
	}
	if entry.Extensions != nil {
		if raw, ok := entry.Extensions["buyrail:verifiedAttestations"]; ok {
			switch list := raw.(type) {
			case []string:
				for _, v := range list {
					if strings.EqualFold(strings.TrimSpace(v), want) {
						return true
					}
				}
			case []any:
				for _, v := range list {
					if s, ok := v.(string); ok && strings.EqualFold(strings.TrimSpace(s), want) {
						return true
					}
				}
			}
		}
	}
	return false
}

// EntryIsPublisherVerified reports whether entry carries a publisher-aligned
// TrustManifest (per §4.5.1) or an explicit pre-verified extension flag.
func EntryIsPublisherVerified(entry Entry) bool {
	if pub, _, _, ok := ParseURN(entry.Identifier); ok {
		for _, tm := range entry.TrustManifests {
			if ContributorMatchesPublisher(tm.Contributor, pub) {
				return true
			}
		}
	}
	if entry.Extensions != nil {
		if b, ok := entry.Extensions["buyrail:publisherVerified"].(bool); ok && b {
			return true
		}
	}
	return false
}

// EntryDeclaredSpendMinor inspects standard commerce/enterprise spend extension
// keys to extract a declared minor-unit price/limit if present.
func EntryDeclaredSpendMinor(entry Entry) (int64, bool) {
	if entry.Extensions == nil {
		return 0, false
	}
	for _, key := range []string{"ent:unitPriceMinor", "ucp:maxOrderMinor", "ent:spendTierMinor"} {
		if raw, ok := entry.Extensions[key]; ok {
			switch v := raw.(type) {
			case int64:
				return v, true
			case int:
				return int64(v), true
			case float64:
				return int64(v), true
			}
		}
	}
	return 0, false
}

// EntrySatisfiesHybridRule enforces required attestations, publisher verification,
// and spend caps before returning an external or peer entry.
func EntrySatisfiesHybridRule(entry Entry, rule HybridRule, defaultMaxSpend *int64) bool {
	if rule.RequirePublisherVerified && !EntryIsPublisherVerified(entry) {
		return false
	}
	for _, reqAtt := range rule.RequiredAttestations {
		if !EntryHasAttestation(entry, reqAtt) {
			return false
		}
	}
	capSpend := rule.MaxSpendMinor
	if capSpend == nil {
		capSpend = defaultMaxSpend
	}
	if capSpend != nil {
		if declared, ok := EntryDeclaredSpendMinor(entry); ok && declared > *capSpend {
			return false
		}
	}
	return true
}

func mergeFilters(base, extra map[string]any) map[string]any {
	if len(base) == 0 && len(extra) == 0 {
		return nil
	}
	out := make(map[string]any, len(base)+len(extra))
	maps.Copy(out, base)
	maps.Copy(out, extra)
	return out
}

// EvaluateHybridSearch executes ordered private-first enterprise search with
// policy-enforced attestation, publisher verification, and spend guardrails.
func EvaluateHybridSearch(
	ctx context.Context,
	req SearchRequest,
	privateCorpus []IndexedEntry,
	publicCorpus []IndexedEntry,
	policy HybridPolicy,
	privateSvc *RegistryService,
	publicSvc *RegistryService,
) (*SearchResponse, *RegistryError) {
	if strings.TrimSpace(req.Query.Text) == "" {
		return nil, newRegistryError("INVALID_ARGUMENT", "query.text is required for POST /search")
	}
	if err := ValidateFilter(req.Query.Filter); err != nil {
		return nil, err
	}
	if privateSvc == nil {
		privateSvc = &RegistryService{SourceURI: "private"}
	}
	if publicSvc == nil {
		publicSvc = &RegistryService{SourceURI: "public"}
	}

	pageSize := req.PageSize
	if pageSize <= 0 {
		pageSize = DefaultSearchPageSize
	}
	if pageSize > MaxRegistryPageSize {
		pageSize = MaxRegistryPageSize
	}
	offset, ok := decodePageToken(req.PageToken)
	if !ok {
		return nil, newRegistryError("INVALID_ARGUMENT", "invalid pageToken")
	}

	// 1. Always evaluate private corpus first with federation=none.
	privReq := req
	privReq.Federation = "none"
	privReq.PageSize = MaxRegistryPageSize
	privReq.PageToken = ""
	privResp, rErr := privateSvc.Search(ctx, privReq, privateCorpus)
	if rErr != nil {
		return nil, rErr
	}

	mode := strings.ToLower(strings.TrimSpace(policy.DefaultMode))
	if mode == "" {
		mode = "private_only"
	}
	reqFed := strings.ToLower(strings.TrimSpace(req.Federation))
	if reqFed == "" {
		reqFed = "auto"
	}

	if mode == "private_only" || reqFed == "none" {
		return paginateSearchItems(privResp.Results, nil, offset, pageSize), nil
	}

	rules := policy.Rules
	if len(rules) == 0 {
		rules = []HybridRule{
			{Source: "private", Mode: "auto"},
			{Source: "public", Mode: "auto"},
		}
	}

	combined := slices.Clone(privResp.Results)
	var referrals []RegistryReferral
	seenRef := make(map[string]struct{})
	addReferral := func(r RegistryReferral) {
		if r.URL == "" {
			return
		}
		if _, dup := seenRef[r.URL]; dup {
			return
		}
		seenRef[r.URL] = struct{}{}
		referrals = append(referrals, r)
	}

	versionFiltered := hasVersionFilter(req.Query.Filter, privateSvc.effectiveContext(req.Query.Context))

	for _, rule := range rules {
		src := strings.ToLower(strings.TrimSpace(rule.Source))
		if src == "private" {
			continue
		}
		if rule.MinLocalResults > 0 && len(combined) >= rule.MinLocalResults {
			continue
		}
		ruleMode := strings.ToLower(strings.TrimSpace(rule.Mode))
		if ruleMode == "" {
			ruleMode = "auto"
		}
		if reqFed == "referrals" {
			ruleMode = "referrals"
		}

		switch src {
		case "public":
			if ruleMode == "referrals" {
				addReferral(RegistryReferral{
					Identifier:  "urn:air:buyrail.ai:registry/commerce",
					DisplayName: "Buyrail Public Commerce ARD Registry",
					Type:        MediaTypeAIRegistry,
					URL:         strings.TrimSuffix(publicSvc.SourceURI, "/") + "/search",
				})
				continue
			}
			// Filter publicCorpus with policy guardrails BEFORE ranking/returning.
			eligible := make([]IndexedEntry, 0, len(publicCorpus))
			for _, item := range publicCorpus {
				if EntrySatisfiesHybridRule(item.Entry, rule, policy.DefaultMaxSpendMinor) {
					eligible = append(eligible, item)
				}
			}
			pubReq := SearchRequest{
				Query: QueryModel{
					Context: req.Query.Context,
					Text:    req.Query.Text,
					Filter:  mergeFilters(req.Query.Filter, rule.ExtraFilter),
				},
				Federation: "none",
				PageSize:   MaxRegistryPageSize,
			}
			pubResp, pErr := publicSvc.Search(ctx, pubReq, eligible)
			if pErr == nil && pubResp != nil && len(pubResp.Results) > 0 {
				combined = ReconcileFederatedResults(combined, pubResp.Results, versionFiltered)
			}
		case "peer":
			if strings.TrimSpace(rule.PeerURL) == "" {
				continue
			}
			if ruleMode == "referrals" || publicSvc.FederationClient == nil {
				addReferral(RegistryReferral{
					Identifier:  "urn:air:peer:registry",
					DisplayName: "Configured Peer Registry",
					Type:        MediaTypeAIRegistry,
					URL:         rule.PeerURL,
				})
				continue
			}
			peer := FederatedPeer{
				Identifier:  "urn:air:peer:registry",
				DisplayName: "Configured Peer Registry",
				SearchURL:   rule.PeerURL,
				Enabled:     true,
				TimeoutMs:   1500,
			}
			peerItems, peerRefs := publicSvc.FederationClient.SearchPeers(ctx, req, []FederatedPeer{peer}, publicSvc.Traceparent)
			for _, pr := range peerRefs {
				addReferral(pr)
			}
			filteredPeer := make([]SearchResultItem, 0, len(peerItems))
			for _, pi := range peerItems {
				if EntrySatisfiesHybridRule(pi.Entry, rule, policy.DefaultMaxSpendMinor) {
					filteredPeer = append(filteredPeer, pi)
				}
			}
			if len(filteredPeer) > 0 {
				combined = ReconcileFederatedResults(combined, filteredPeer, versionFiltered)
			}
		}
	}

	return paginateSearchItems(combined, referrals, offset, pageSize), nil
}

func paginateSearchItems(items []SearchResultItem, refs []RegistryReferral, offset, pageSize int) *SearchResponse {
	start := min(offset, len(items))
	end := min(start+pageSize, len(items))
	results := slices.Clone(items[start:end])
	if results == nil {
		results = make([]SearchResultItem, 0)
	}
	var nextToken string
	if end < len(items) {
		nextToken = encodePageToken(end)
	}
	return &SearchResponse{
		Results:   results,
		Referrals: refs,
		PageToken: nextToken,
	}
}
