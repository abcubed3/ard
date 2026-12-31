package ard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"
)

func TestCustomTaxonomyFilteringAndFaceting(t *testing.T) {
	ctx := context.Background()
	tax := OrgTaxonomy{
		Namespaces: map[string]string{
			"unspsc": "https://unspsc.org/ns#",
			"ent":    "https://acme.example/ns/enterprise#",
			"esg":    "https://acme.example/ns/esg#",
		},
		Terms: map[string]TaxonomyTerm{
			"unspsc:code":    {IRI: "https://unspsc.org/ns#code", Label: "UNSPSC Code", Facetable: true},
			"ent:vendorTier": {IRI: "https://acme.example/ns/enterprise#vendorTier", Label: "ERP Vendor Tier", Facetable: true},
			"esg:soc2":       {IRI: "https://acme.example/ns/esg#soc2", Label: "SOC2 Compliant", Facetable: true},
		},
	}
	doc := tax.ContextDocument()
	if doc["@context"] == nil {
		t.Fatal("expected @context in ContextDocument")
	}

	svc := &RegistryService{
		SourceURI:      "https://acme.registry.buyrail.ai/v1",
		DefaultContext: tax.Namespaces,
	}
	corpus := []IndexedEntry{
		{
			Entry: Entry{
				Identifier:            "urn:air:supplier-a.example:erp",
				DisplayName:           "Supplier A Industrial Fasteners",
				Type:                  MediaTypeUCPProfile,
				URL:                   "https://supplier-a.example/.well-known/ucp",
				Version:               "1.0.0",
				RepresentativeQueries: []string{"order industrial fasteners"},
				Extensions: map[string]any{
					"unspsc:code":    "31161500",
					"ent:vendorTier": "tier-1",
					"esg:soc2":       true,
				},
			},
		},
		{
			Entry: Entry{
				Identifier:            "urn:air:supplier-b.example:erp",
				DisplayName:           "Supplier B Office Fasteners",
				Type:                  MediaTypeUCPProfile,
				URL:                   "https://supplier-b.example/.well-known/ucp",
				Version:               "1.0.0",
				RepresentativeQueries: []string{"order office fasteners"},
				Extensions: map[string]any{
					"unspsc:code":    "44122100",
					"ent:vendorTier": "tier-2",
					"esg:soc2":       false,
				},
			},
		},
	}

	// Filter using org-defined prefix WITHOUT caller repeating @context.
	resp, rErr := svc.Search(ctx, SearchRequest{
		Query: QueryModel{
			Text: "fasteners",
			Filter: map[string]any{
				"ent:vendorTier": "tier-1",
				"esg:soc2":       true,
			},
		},
		Federation: "none",
	}, corpus)
	if rErr != nil {
		t.Fatalf("Search failed: %v", rErr)
	}
	if len(resp.Results) != 1 || resp.Results[0].Entry.Identifier != "urn:air:supplier-a.example:erp" {
		t.Fatalf("expected only supplier-a, got %+v", resp.Results)
	}

	// Cross-prefix IRI equivalence works with DefaultContext.
	aliasResp, rErr := svc.Search(ctx, SearchRequest{
		Query: QueryModel{
			Context: map[string]any{"x": "https://unspsc.org/ns#"},
			Text:    "fasteners",
			Filter:  map[string]any{"x:code": "31161500"},
		},
		Federation: "none",
	}, corpus)
	if rErr != nil || len(aliasResp.Results) != 1 {
		t.Fatalf("expected cross-prefix match for unspsc:code, got %+v err=%v", aliasResp, rErr)
	}

	// Explore facets on org taxonomy terms.
	exp, rErr := svc.Explore(ctx, ExploreRequest{
		ResultType: ExploreResultType{
			Facets: []FacetRequest{
				{Field: "ent:vendorTier"},
				{Field: "unspsc:code"},
			},
		},
	}, corpus)
	if rErr != nil {
		t.Fatalf("Explore failed: %v", rErr)
	}
	if len(exp.Facets["ent:vendorTier"].Buckets) != 2 {
		t.Fatalf("expected 2 vendorTier buckets, got %+v", exp.Facets["ent:vendorTier"])
	}
}

func TestHybridFederationPolicyEnforcement(t *testing.T) {
	ctx := context.Background()
	privCorpus := []IndexedEntry{
		{
			Entry: Entry{
				Identifier:            "urn:air:internal-roaster.example:coffee",
				DisplayName:           "Approved Internal Coffee Vendor",
				Type:                  MediaTypeUCPProfile,
				URL:                   "https://internal-roaster.example/.well-known/ucp",
				Version:               "1.0.0",
				RepresentativeQueries: []string{"wholesale coffee beans"},
			},
		},
	}
	pubCorpus := []IndexedEntry{
		{
			Entry: Entry{
				Identifier:            "urn:air:kyb-coffee.example:store",
				DisplayName:           "KYB Verified Coffee Roaster",
				Type:                  MediaTypeUCPProfile,
				URL:                   "https://kyb-coffee.example/.well-known/ucp",
				Version:               "1.0.0",
				RepresentativeQueries: []string{"wholesale coffee beans"},
				TrustManifests: []TrustManifest{{
					Contributor:  "did:web:kyb-coffee.example",
					Attestations: []TrustAttestation{{Type: "Buyrail-Stripe-KYB-Verified", URI: "https://buyrail.ai/trust"}},
				}},
				Extensions: map[string]any{"ent:unitPriceMinor": int64(25000)},
			},
		},
		{
			Entry: Entry{
				Identifier:            "urn:air:unverified-coffee.example:store",
				DisplayName:           "Unverified Coffee Seller",
				Type:                  MediaTypeUCPProfile,
				URL:                   "https://unverified-coffee.example/.well-known/ucp",
				Version:               "1.0.0",
				RepresentativeQueries: []string{"wholesale coffee beans"},
				Extensions:            map[string]any{"ent:unitPriceMinor": int64(10000)},
			},
		},
		{
			Entry: Entry{
				Identifier:            "urn:air:expensive-kyb.example:store",
				DisplayName:           "Expensive KYB Coffee Machine",
				Type:                  MediaTypeUCPProfile,
				URL:                   "https://expensive-kyb.example/.well-known/ucp",
				Version:               "1.0.0",
				RepresentativeQueries: []string{"wholesale coffee beans"},
				TrustManifests: []TrustManifest{{
					Contributor:  "did:web:expensive-kyb.example",
					Attestations: []TrustAttestation{{Type: "Buyrail-Stripe-KYB-Verified", URI: "https://buyrail.ai/trust"}},
				}},
				Extensions: map[string]any{"ent:unitPriceMinor": int64(99000)},
			},
		},
	}

	// private_only returns zero public results.
	privOnly, err := EvaluateHybridSearch(ctx, SearchRequest{Query: QueryModel{Text: "coffee beans"}},
		privCorpus, pubCorpus, HybridPolicy{DefaultMode: "private_only"}, nil, nil)
	if err != nil || len(privOnly.Results) != 1 || privOnly.Results[0].Entry.Identifier != "urn:air:internal-roaster.example:coffee" {
		t.Fatalf("private_only leaked or missed results: %+v err=%v", privOnly, err)
	}

	// hybrid enforces required KYB attestation + publisher verification + maxSpendMinor.
	capMinor := int64(50000)
	hyb, err := EvaluateHybridSearch(ctx, SearchRequest{Query: QueryModel{Text: "coffee beans"}},
		privCorpus, pubCorpus, HybridPolicy{
			DefaultMode: "hybrid",
			Rules: []HybridRule{
				{Source: "private", Mode: "auto"},
				{
					Source:                   "public",
					Mode:                     "auto",
					RequiredAttestations:     []string{"Buyrail-Stripe-KYB-Verified"},
					RequirePublisherVerified: true,
					MaxSpendMinor:            &capMinor,
				},
			},
		}, nil, nil)
	if err != nil {
		t.Fatalf("hybrid search failed: %v", err)
	}
	if len(hyb.Results) != 2 {
		t.Fatalf("expected exactly 2 results (internal + compliant KYB), got %+v", hyb.Results)
	}
	ids := map[string]bool{}
	for _, r := range hyb.Results {
		ids[r.Entry.Identifier] = true
	}
	if !ids["urn:air:internal-roaster.example:coffee"] || !ids["urn:air:kyb-coffee.example:store"] {
		t.Fatalf("unexpected hybrid result IDs: %v", ids)
	}
}

func TestWatchDiffAndSigning(t *testing.T) {
	base := Entry{
		Identifier:   "urn:air:acme.example:supplier/1",
		Type:         MediaTypeUCPProfile,
		URL:          "https://acme.example/.well-known/ucp",
		Version:      "1.0.0",
		Capabilities: []string{"checkout"},
		TrustManifests: []TrustManifest{{
			Contributor:  "did:web:acme.example",
			Attestations: []TrustAttestation{{Type: "SOC2", URI: "https://acme.example/soc2"}},
			Signature:    &TrustSignature{Signer: "did:web:acme.example", Profile: SignatureProfileES256JCS, JWS: "old-jws"},
		}},
	}
	// Identical entry emits zero events.
	if evs, _, _, _ := DiffEntries(&base, &base); len(evs) != 0 {
		t.Fatalf("expected no events for identical entries, got %v", evs)
	}

	updated := base
	updated.Version = "1.1.0"
	updated.Capabilities = []string{"checkout", "negotiation"}
	updated.TrustManifests = []TrustManifest{{
		Contributor:  "did:web:acme.example",
		Attestations: []TrustAttestation{{Type: "SOC2", URI: "https://acme.example/soc2"}, {Type: "ISO27001", URI: "https://acme.example/iso"}},
		Signature:    &TrustSignature{Signer: "did:web:acme.example", Profile: SignatureProfileES256JCS, JWS: "new-jws"},
	}}
	evs, fields, prevDig, nextDig := DiffEntries(&base, &updated)
	if prevDig == nextDig || len(fields) < 4 {
		t.Fatalf("unexpected diff: evs=%v fields=%v prev=%s next=%s", evs, fields, prevDig, nextDig)
	}
	for _, want := range []string{WatchEventVersionChanged, WatchEventCapabilitiesChanged, WatchEventAttestationsChanged, WatchEventKeysChanged, WatchEventTrustChanged} {
		found := false
		for _, got := range evs {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing event type %q in %v", want, evs)
		}
	}

	if !MatchesIdentifierPattern("urn:air:acme.example:*", base.Identifier) {
		t.Fatal("expected wildcard prefix match")
	}
	if MatchesIdentifierPattern("urn:air:other.example:*", base.Identifier) {
		t.Fatal("expected wildcard prefix mismatch")
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	payload, _ := json.Marshal(WatchEvent{
		EventID:       "wev_1",
		OrgID:         "acme",
		Identifier:    base.Identifier,
		EventTypes:    evs,
		ChangedFields: fields,
		OccurredAt:    time.Now().UTC().Format(time.RFC3339),
	})
	jws, hmacSig, digest, err := SignWatchEvent(priv, "did:web:buyrail.ai#k1", "super-secret", payload)
	if err != nil || jws == "" || hmacSig == "" || digest == "" {
		t.Fatalf("SignWatchEvent failed: jws=%q hmac=%q digest=%q err=%v", jws, hmacSig, digest, err)
	}
	canon, _ := Canonicalize(payload)
	if !VerifyWatchHMAC("super-secret", canon, hmacSig) {
		t.Fatal("expected VerifyWatchHMAC to succeed")
	}
	if VerifyWatchHMAC("wrong-secret", canon, hmacSig) {
		t.Fatal("expected VerifyWatchHMAC to reject wrong secret")
	}
}

func TestEnterpriseHelpers(t *testing.T) {
	if got := mergeFilters(nil, nil); got != nil {
		t.Fatalf("mergeFilters(nil, nil) = %v, want nil", got)
	}
	merged := mergeFilters(map[string]any{"a": "1", "b": "2"}, map[string]any{"b": "override", "c": "3"})
	if merged["a"] != "1" || merged["b"] != "override" || merged["c"] != "3" {
		t.Fatalf("unexpected merged filters: %v", merged)
	}

	// EntryHasAttestation: empty, TrustManifest match (case-insensitive), extension []string and []any, miss.
	if !EntryHasAttestation(Entry{}, "   ") {
		t.Fatal("empty attType should match")
	}
	tmEntry := Entry{
		TrustManifests: []TrustManifest{{Attestations: []TrustAttestation{{Type: "urn:att:SOC2"}}}},
	}
	if !EntryHasAttestation(tmEntry, "urn:att:soc2") {
		t.Fatal("expected TrustManifest attestation match")
	}
	strExt := Entry{Extensions: map[string]any{"buyrail:verifiedAttestations": []string{"ISO27001"}}}
	if !EntryHasAttestation(strExt, "iso27001") {
		t.Fatal("expected []string extension attestation match")
	}
	anyExt := Entry{Extensions: map[string]any{"buyrail:verifiedAttestations": []any{"pci-dss"}}}
	if !EntryHasAttestation(anyExt, "PCI-DSS") {
		t.Fatal("expected []any extension attestation match")
	}
	if EntryHasAttestation(anyExt, "missing") {
		t.Fatal("expected false for missing attestation")
	}

	// EntryDeclaredSpendMinor: nil, int64, int, float64, string/missing.
	if _, ok := EntryDeclaredSpendMinor(Entry{}); ok {
		t.Fatal("expected false for nil extensions")
	}
	if got, ok := EntryDeclaredSpendMinor(Entry{Extensions: map[string]any{"ent:unitPriceMinor": int64(500)}}); !ok || got != 500 {
		t.Fatalf("int64 spend = (%d, %v), want (500, true)", got, ok)
	}
	if got, ok := EntryDeclaredSpendMinor(Entry{Extensions: map[string]any{"ucp:maxOrderMinor": 250}}); !ok || got != 250 {
		t.Fatalf("int spend = (%d, %v), want (250, true)", got, ok)
	}
	if got, ok := EntryDeclaredSpendMinor(Entry{Extensions: map[string]any{"ent:spendTierMinor": float64(999)}}); !ok || got != 999 {
		t.Fatalf("float64 spend = (%d, %v), want (999, true)", got, ok)
	}
	if _, ok := EntryDeclaredSpendMinor(Entry{Extensions: map[string]any{"ent:unitPriceMinor": "not-a-number"}}); ok {
		t.Fatal("expected false for string spend")
	}
}
