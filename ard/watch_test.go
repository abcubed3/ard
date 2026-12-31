// Tests canonical watch event diffing, subscription matchers, and JWS/HMAC webhook signing.

package ard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"slices"
	"testing"
)

func TestDiffEntries(t *testing.T) {
	if types, fields, p, n := DiffEntries(nil, nil); types != nil || fields != nil || p != "" || n != "" {
		t.Fatalf("nil/nil unexpected: %v %v %q %q", types, fields, p, n)
	}

	base := Entry{
		Identifier:            "urn:air:acme.example:svc:agent",
		DisplayName:           "Acme",
		Type:                  MediaTypeMCPServerCard,
		URL:                   "https://acme.example/mcp",
		Version:               "1.0.0",
		UpdatedAt:             "2026-01-01T00:00:00Z",
		Capabilities:          []string{"search"},
		Tags:                  []string{"v1"},
		RepresentativeQueries: []string{"find acme"},
		Extensions:            map[string]any{"x:tier": "free"},
		TrustManifests: []TrustManifest{
			{
				Contributor:  "did:web:acme.example",
				Attestations: []TrustAttestation{{Type: "soc2", URI: "https://acme.example/soc2"}},
				Signature:    &TrustSignature{Signer: "did:web:acme.example", Profile: SignatureProfileES256JCS, JWS: "sig1"},
			},
		},
	}

	// Added & Removed & Identical.
	if types, _, p, n := DiffEntries(nil, &base); !slices.Contains(types, WatchEventAdded) || p != "" || n == "" {
		t.Fatalf("added unexpected: %v %q %q", types, p, n)
	}
	if types, _, p, n := DiffEntries(&base, nil); !slices.Contains(types, WatchEventRemoved) || p == "" || n != "" {
		t.Fatalf("removed unexpected: %v %q %q", types, p, n)
	}
	if types, _, p, n := DiffEntries(&base, &base); len(types) != 0 || p != n {
		t.Fatalf("identical unexpected: %v %q %q", types, p, n)
	}

	// Mutate every tracked category.
	next := base
	next.Version = "2.0.0"
	next.Capabilities = []string{"search", "book"}
	next.Tags = []string{"v2"}
	next.RepresentativeQueries = []string{"book acme"}
	next.DisplayName = "Acme v2"
	next.Extensions = map[string]any{"x:tier": "pro"}
	next.TrustManifests = []TrustManifest{
		{
			Contributor:  "did:web:acme.example",
			Attestations: []TrustAttestation{{Type: "iso27001", URI: "https://acme.example/iso"}},
			Signature:    &TrustSignature{Signer: "did:web:acme.example", Profile: SignatureProfileES256JCS, JWS: "sig2"},
		},
	}
	types, fields, _, _ := DiffEntries(&base, &next)
	for _, want := range []string{
		WatchEventVersionChanged,
		WatchEventCapabilitiesChanged,
		WatchEventMetadataChanged,
		WatchEventAttestationsChanged,
		WatchEventKeysChanged,
		WatchEventTrustChanged,
	} {
		if !slices.Contains(types, want) {
			t.Errorf("missing event type %q in %v", want, types)
		}
	}
	for _, wantField := range []string{"version", "capabilities", "tags", "representativeQueries", "metadata", "extensions", "trustManifests.attestations", "trustManifests.signature"} {
		if !slices.Contains(fields, wantField) {
			t.Errorf("missing changed field %q in %v", wantField, fields)
		}
	}

	// Fallback when only UpdatedAt changes.
	onlyTS := base
	onlyTS.UpdatedAt = "2026-02-02T00:00:00Z"
	types, fields, _, _ = DiffEntries(&base, &onlyTS)
	if !slices.Contains(types, WatchEventMetadataChanged) || !slices.Contains(fields, "entry") {
		t.Fatalf("expected fallback metadata/entry diff, got types=%v fields=%v", types, fields)
	}
}

func TestWatchMatchersAndSigning(t *testing.T) {
	if !MatchesIdentifierPattern("", "urn:air:a:b") || !MatchesIdentifierPattern("*", "urn:air:a:b") {
		t.Fatalf("empty/* should match any identifier")
	}
	if !MatchesIdentifierPattern("urn:air:acme.com:*", "urn:air:acme.com:svc:agent") {
		t.Fatalf("prefix wildcard should match")
	}
	if !MatchesIdentifierPattern("urn:air:acme.com:svc", "urn:air:acme.com:svc") {
		t.Fatalf("exact match should match")
	}
	if MatchesIdentifierPattern("urn:air:other.com:*", "urn:air:acme.com:svc") {
		t.Fatalf("mismatched prefix should not match")
	}

	if MatchesWatchEventTypes(nil, nil) {
		t.Fatalf("empty emitted should return false")
	}
	if !MatchesWatchEventTypes(nil, []string{WatchEventAdded}) {
		t.Fatalf("empty filter should match non-empty emitted")
	}
	if !MatchesWatchEventTypes([]string{"*"}, []string{WatchEventAdded}) {
		t.Fatalf("wildcard filter should match")
	}
	if !MatchesWatchEventTypes([]string{"ENTRY_ADDED"}, []string{WatchEventAdded}) {
		t.Fatalf("case-insensitive filter should match")
	}
	if MatchesWatchEventTypes([]string{WatchEventRemoved}, []string{WatchEventAdded}) {
		t.Fatalf("mismatched event type should return false")
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	payload := []byte(`{"b":2,"a":1}`)
	jwsSig, hmacSig, digest, err := SignWatchEvent(priv, "did:web:a.example#k1", "secret", payload)
	if err != nil || jwsSig == "" || hmacSig == "" || digest == "" {
		t.Fatalf("SignWatchEvent = (%q, %q, %q, %v)", jwsSig, hmacSig, digest, err)
	}
	canonical, _ := Canonicalize(payload)
	if !VerifyWatchHMAC("secret", canonical, hmacSig) {
		t.Fatalf("VerifyWatchHMAC failed for valid signature")
	}
	if VerifyWatchHMAC("", canonical, hmacSig) || VerifyWatchHMAC("secret", canonical, "") || VerifyWatchHMAC("wrong", canonical, hmacSig) {
		t.Fatalf("VerifyWatchHMAC should reject empty/wrong values")
	}
	if _, _, _, err := SignWatchEvent(nil, "", "secret", []byte("{not-json")); err == nil {
		t.Fatalf("expected error on invalid JSON payload")
	}
}
