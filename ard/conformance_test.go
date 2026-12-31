// Tests ARD v1.0 §D.1/§D.2 manifest conformance validation and all finding codes.

package ard

import (
	"slices"
	"testing"
)

func hasFindingCode(rep ConformanceReport, code string) bool {
	return slices.ContainsFunc(rep.Findings, func(f ConformanceFinding) bool {
		return f.Code == code
	})
}

func TestValidateManifest_AllFindingCodes(t *testing.T) {
	// Root not a JSON object.
	if rep := ValidateManifest([]byte(`[]`)); !hasFindingCode(rep, "INVALID_MANIFEST") {
		t.Fatalf("expected INVALID_MANIFEST, got %+v", rep)
	}
	// Missing entries.
	if rep := ValidateManifest([]byte(`{"specVersion":"1.0"}`)); !hasFindingCode(rep, "MISSING_ENTRIES") {
		t.Fatalf("expected MISSING_ENTRIES, got %+v", rep)
	}
	// Invalid entries type.
	if rep := ValidateManifest([]byte(`{"specVersion":"1.0","entries":"bad"}`)); !hasFindingCode(rep, "INVALID_ENTRIES") {
		t.Fatalf("expected INVALID_ENTRIES, got %+v", rep)
	}

	// Valid inline data entry (no url).
	inline := []byte(`{
		"specVersion": "1.0",
		"entries": [{
			"identifier": "urn:air:acme.example:inline:agent",
			"displayName": "Inline",
			"type": "application/mcp-server-card+json",
			"data": {"endpoint": "https://acme.example/mcp"},
			"representativeQueries": ["one query", "two query"]
		}]
	}`)
	rep := ValidateManifest(inline)
	if !rep.Valid || !hasFindingCode(rep, "NO_TRUST_MANIFESTS") {
		t.Fatalf("expected valid inline data manifest with NO_TRUST_MANIFESTS info, got %+v", rep)
	}

	// Trigger remaining entry/trustManifest/signature finding codes.
	kitchenSink := []byte(`{
		"entries": [
			"not-an-object",
			{
				"identifier": "not-a-uri",
				"type": "",
				"representativeQueries": "bad",
				"trustManifests": "bad"
			},
			{
				"identifier": "urn:air:acme.example:dup:agent",
				"version": "1.0.0",
				"type": "application/mcp-server-card+json",
				"url": "relative/path",
				"representativeQueries": ["only one"],
				"trustManifests": [
					"not-an-object",
					{"signature": "not-an-object"},
					{
						"contributor": "did:web:other.example",
						"extra": true,
						"signature": {"signer": "did:web:wrong.example"}
					}
				]
			},
			{
				"identifier": "urn:air:acme.example:dup:agent",
				"version": "1.0.0",
				"type": "application/mcp-server-card+json",
				"url": "https://acme.example/a",
				"representativeQueries": ["1","2","3","4","5","6"]
			},
			{
				"identifier": "urn:air:acme.example:dup:agent",
				"type": "application/mcp-server-card+json",
				"url": "https://acme.example/b",
				"representativeQueries": ["a","b"]
			}
		]
	}`)
	rep = ValidateManifest(kitchenSink)
	for _, code := range []string{
		"MISSING_SPEC_VERSION",
		"INVALID_ENTRY",
		"INVALID_IDENTIFIER",
		"MISSING_TYPE",
		"MISSING_URL_OR_DATA",
		"INVALID_URL",
		"INVALID_REPRESENTATIVE_QUERIES",
		"REPRESENTATIVE_QUERIES_COUNT",
		"INVALID_TRUST_MANIFESTS",
		"INVALID_TRUST_MANIFEST",
		"MISSING_CONTRIBUTOR",
		"UNKNOWN_TRUST_MANIFEST_FIELD",
		"INVALID_SIGNATURE",
		"MISSING_SIGNATURE_FIELD",
		"SIGNER_CONTRIBUTOR_MISMATCH",
		"NO_PUBLISHER_MANIFEST",
		"DUPLICATE_IDENTIFIER_VERSION",
	} {
		if !hasFindingCode(rep, code) {
			t.Errorf("expected finding code %q in %+v", code, rep.Findings)
		}
	}
}
