package ard

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestVersionsSemVerAndUpdatedAt(t *testing.T) {
	entries := []Entry{
		{Identifier: "urn:air:acme.com:agent", Version: "1.0.0", UpdatedAt: "2026-06-01T00:00:00Z"},
		{Identifier: "urn:air:acme.com:agent", Version: "2.0.0-rc.1", UpdatedAt: "2026-07-01T00:00:00Z"},
		{Identifier: "urn:air:acme.com:agent", Version: "2.0.0+build.1", UpdatedAt: "2026-05-01T00:00:00Z"},
	}
	latest := SelectLatestByIdentifier(entries)
	if len(latest) != 1 || latest[0].Version != "2.0.0+build.1" {
		t.Fatalf("expected 2.0.0+build.1 via SemVer §11, got %+v", latest)
	}

	// Mixed SemVer + non-SemVer falls back to RFC 3339 updatedAt.
	mixed := []Entry{
		{Identifier: "urn:air:acme.com:agent", Version: "2.0.0", UpdatedAt: "2026-01-01T00:00:00Z"},
		{Identifier: "urn:air:acme.com:agent", Version: "vnext", UpdatedAt: "2026-09-01T00:00:00Z"},
	}
	latestMixed := SelectLatestByIdentifier(mixed)
	if len(latestMixed) != 1 || latestMixed[0].Version != "vnext" {
		t.Fatalf("expected vnext via updatedAt fallback, got %+v", latestMixed)
	}
}

func TestFilterPathProfileAndCrossPrefixJSONLD(t *testing.T) {
	entry := Entry{
		Context: []any{
			BaseContextURL,
			map[string]string{"okf": "https://openknowledgeformat.org/ns#"},
		},
		Identifier: "urn:air:acme.com:finance/agent",
		Type:       MediaTypeA2AAgentCard,
		URL:        "https://acme.com/agent.json",
		TrustManifests: []TrustManifest{{
			Contributor: "did:web:acme.com",
			Attestations: []TrustAttestation{
				{Type: "SOC2-Type2", URI: "https://acme.com/soc2"},
			},
		}},
		Extensions: map[string]any{
			"okf:taxonomy": []string{"us-gaap"},
		},
	}

	// Cross-prefix IRI resolution: query uses `openknowledge:` mapped to same namespace IRI as `okf:`.
	ok, err := MatchesFilter(entry, map[string]any{
		"openknowledge:taxonomy": []string{"us-gaap"},
		"publisher":              []string{"acme.com"},
		"$.trustManifests[*].attestations[*].type": []string{"SOC2-Type2"},
	}, map[string]string{"openknowledge": "https://openknowledgeformat.org/ns#"})
	if err != nil || !ok {
		t.Fatalf("expected cross-prefix + path filter match, ok=%v err=%v", ok, err)
	}

	// Disallowed JSONPath selectors outside ARD Filter Path Profile MUST return INVALID_ARGUMENT.
	badPaths := []string{
		"$",
		"$..contributor",
		"$.trustManifests[?@.contributor=='did:web:acme.com']",
		"$.trustManifests[0].contributor",
		"$.trustManifests[0:2]",
		"$[*].contributor",
	}
	for _, bp := range badPaths {
		if _, rErr := MatchesFilter(entry, map[string]any{bp: []string{"x"}}, nil); rErr == nil || rErr.ErrorCode != "INVALID_ARGUMENT" {
			t.Fatalf("expected INVALID_ARGUMENT for %q, got %v", bp, rErr)
		}
	}
}

func TestRegistrySearchExploreAndListAgents(t *testing.T) {
	now := time.Now().UTC()
	corpus := []IndexedEntry{
		{
			Entry: Entry{
				Identifier:            "urn:air:veloce.buyrail.store:commerce/coffee:agent",
				DisplayName:           "Veloce Espresso Roasters",
				Type:                  MediaTypeA2AAgentCard,
				URL:                   "https://veloce.buyrail.store/.well-known/agent-card.json",
				Version:               "1.4.2",
				UpdatedAt:             "2026-06-01T00:00:00Z",
				Description:           "Order single-origin espresso beans delivered in Seattle.",
				Tags:                  []string{"coffee", "espresso", "seattle"},
				RepresentativeQueries: []string{"buy espresso beans in Seattle", "order roasted coffee"},
				TrustManifests: []TrustManifest{{
					Contributor:  "did:web:buyrail.ai",
					Attestations: []TrustAttestation{{Type: "Buyrail-Stripe-KYB-Verified", URI: "https://edge.buyrail.ai/att/v"}},
				}},
			},
			Embedding: ComputeLocalEmbedding("Veloce Espresso Roasters buy espresso beans Seattle roasted coffee"),
			CreatedAt: now,
		},
		{
			// Newer version switched to MCP Server Card — tests §4.6 filter-before-collapse!
			Entry: Entry{
				Identifier:            "urn:air:veloce.buyrail.store:commerce/coffee:agent",
				DisplayName:           "Veloce Espresso MCP",
				Type:                  MediaTypeMCPServerCard,
				URL:                   "https://veloce.buyrail.store/.well-known/mcp-server-card.json",
				Version:               "2.0.0",
				UpdatedAt:             "2026-08-01T00:00:00Z",
				Description:           "MCP commerce server for single-origin espresso beans in Seattle.",
				Tags:                  []string{"coffee", "mcp", "seattle"},
				RepresentativeQueries: []string{"buy espresso beans in Seattle", "espresso MCP server"},
			},
			Embedding: ComputeLocalEmbedding("Veloce Espresso MCP buy espresso beans Seattle coffee"),
			CreatedAt: now,
		},
		{
			Entry: Entry{
				Identifier:            "urn:air:apex.buyrail.store:commerce/bolts:server",
				DisplayName:           "Apex Industrial Fasteners",
				Type:                  MediaTypeMCPServerCard,
				URL:                   "https://apex.buyrail.store/.well-known/mcp-server-card.json",
				Version:               "1.0.0",
				UpdatedAt:             "2026-07-01T00:00:00Z",
				Description:           "Stainless steel bolts, lock nuts, and wholesale washers.",
				Tags:                  []string{"hardware", "b2b", "bolts"},
				RepresentativeQueries: []string{"order stainless steel M6 bolts wholesale"},
			},
			Embedding: ComputeLocalEmbedding("Apex Industrial Fasteners stainless steel bolts wholesale washers"),
			CreatedAt: now,
		},
	}

	rs := &RegistryService{
		SourceURI: "https://registry.buyrail.ai/v1",
		Referrals: []RegistryReferral{{
			Identifier:  "urn:air:huggingface.co:registry/discover",
			DisplayName: "Hugging Face Discover",
			Type:        MediaTypeAIRegistry,
			URL:         "https://huggingface-hf-discover.hf.space/search",
		}},
	}

	// 1. Default search collapses coffee identifier to 2.0.0 (MCP), returns referral URL verbatim.
	res, rErr := rs.Search(context.Background(), SearchRequest{
		Query:      QueryModel{Text: "espresso beans in Seattle"},
		Federation: "referrals",
		PageSize:   5,
	}, corpus)
	if rErr != nil {
		t.Fatalf("Search: %v", rErr)
	}
	if len(res.Results) == 0 || res.Results[0].Entry.Version != "2.0.0" {
		t.Fatalf("expected latest 2.0.0 espresso entry first, got %+v", res.Results)
	}
	if len(res.Referrals) != 1 || res.Referrals[0].URL != "https://huggingface-hf-discover.hf.space/search" {
		t.Fatalf("unexpected referrals: %+v", res.Referrals)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal SearchResponse: %v", err)
	}
	if len(raw) == 0 {
		t.Fatalf("empty marshaled response")
	}

	// 2. Filtering by type=A2A selects 1.4.2 (latest matching filter per §4.6)!
	a2aRes, rErr := rs.Search(context.Background(), SearchRequest{
		Query: QueryModel{
			Text:   "espresso beans",
			Filter: map[string]any{"type": []string{MediaTypeA2AAgentCard}},
		},
		Federation: "none",
	}, corpus)
	if rErr != nil || len(a2aRes.Results) != 1 || a2aRes.Results[0].Entry.Version != "1.4.2" {
		t.Fatalf("expected 1.4.2 A2A entry after filter-before-collapse, got res=%+v err=%v", a2aRes, rErr)
	}

	// 3. Explore computes facet buckets and otherCount accurately.
	expRes, rErr := rs.Explore(context.Background(), ExploreRequest{
		ResultType: ExploreResultType{
			Facets: []FacetRequest{
				{Field: "type", Limit: 1},
				{Field: "publisher"},
			},
		},
	}, corpus)
	if rErr != nil {
		t.Fatalf("Explore: %v", rErr)
	}
	if expRes.Facets["type"].Buckets[0].Count != 2 || expRes.Facets["type"].OtherCount != 0 {
		// Latest set has 2 MCP entries (veloce 2.0.0 + apex 1.0.0)
		t.Fatalf("unexpected type facet: %+v", expRes.Facets["type"])
	}

	// 4. GET /agents returns ALL versions (3 total) and supports EBNF filter.
	listAll, rErr := rs.ListAgents(ListAgentsParams{OrderBy: "displayName"}, corpus)
	if rErr != nil || listAll.Total != 3 {
		t.Fatalf("expected 3 total versions in ListAgents, got total=%d err=%v", listAll.Total, rErr)
	}
	listFiltered, rErr := rs.ListAgents(ListAgentsParams{
		Filter: "type = 'application/a2a-agent-card+json' AND publisherId = 'veloce.buyrail.store'",
	}, corpus)
	if rErr != nil || listFiltered.Total != 1 || listFiltered.Items[0].Version != "1.4.2" {
		t.Fatalf("unexpected filtered ListAgents: %+v err=%v", listFiltered, rErr)
	}
}

func TestRegistryErrorAndPageTokens(t *testing.T) {
	err := newRegistryError("INVALID_ARGUMENT", "bad input")
	if got := err.Error(); got != "INVALID_ARGUMENT: bad input" {
		t.Fatalf("RegistryError.Error() = %q", got)
	}

	if off, ok := decodePageToken(""); !ok || off != 0 {
		t.Fatalf("empty token = (%d, %v), want (0, true)", off, ok)
	}
	tok := encodePageToken(25)
	if off, ok := decodePageToken(tok); !ok || off != 25 {
		t.Fatalf("round-trip token = (%d, %v), want (25, true)", off, ok)
	}
	for _, bad := range []string{"!!!", "bm9wcmVmaXg", "b2ZmOi0x", "b2ZmOmFiYw"} {
		if _, ok := decodePageToken(bad); ok {
			t.Errorf("decodePageToken(%q) expected ok=false", bad)
		}
	}

	// Multi-page Search and ListAgents pagination + invalid PageToken error.
	var corpus []IndexedEntry
	for i := range 5 {
		e := Entry{
			Identifier:            "urn:air:acme.example:coffee/svc" + string(rune('a'+i)) + ":agent",
			DisplayName:           "Espresso Service",
			Type:                  MediaTypeMCPServerCard,
			URL:                   "https://acme.example/mcp",
			Version:               "1.0.0",
			RepresentativeQueries: []string{"espresso coffee"},
		}
		corpus = append(corpus, IndexedEntry{Entry: e, Embedding: ComputeLocalEmbedding(EntrySearchText(e))})
	}
	rs := &RegistryService{SourceURI: "https://registry.example"}

	p1, rErr := rs.Search(context.Background(), SearchRequest{
		Query:      QueryModel{Text: "espresso coffee"},
		Federation: "none",
		PageSize:   2,
	}, corpus)
	if rErr != nil || len(p1.Results) != 2 || p1.PageToken == "" {
		t.Fatalf("page 1 Search unexpected: len=%d next=%q err=%v", len(p1.Results), p1.PageToken, rErr)
	}
	p2, rErr := rs.Search(context.Background(), SearchRequest{
		Query:      QueryModel{Text: "espresso coffee"},
		Federation: "none",
		PageSize:   2,
		PageToken:  p1.PageToken,
	}, corpus)
	if rErr != nil || len(p2.Results) != 2 {
		t.Fatalf("page 2 Search unexpected: len=%d err=%v", len(p2.Results), rErr)
	}
	if _, rErr := rs.Search(context.Background(), SearchRequest{
		Query:      QueryModel{Text: "espresso"},
		Federation: "none",
		PageToken:  "!!!",
	}, corpus); rErr == nil {
		t.Fatalf("expected error on invalid Search pageToken")
	}

	l1, rErr := rs.ListAgents(ListAgentsParams{PageSize: 2}, corpus)
	if rErr != nil || len(l1.Items) != 2 || l1.PageToken == "" {
		t.Fatalf("page 1 ListAgents unexpected: len=%d next=%q err=%v", len(l1.Items), l1.PageToken, rErr)
	}
	l2, rErr := rs.ListAgents(ListAgentsParams{PageSize: 2, PageToken: l1.PageToken}, corpus)
	if rErr != nil || len(l2.Items) != 2 {
		t.Fatalf("page 2 ListAgents unexpected: len=%d err=%v", len(l2.Items), rErr)
	}
	if _, rErr := rs.ListAgents(ListAgentsParams{PageToken: "!!!"}, corpus); rErr == nil {
		t.Fatalf("expected error on invalid ListAgents pageToken")
	}
}
