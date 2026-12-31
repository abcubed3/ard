package ard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestJCSCanonicalizationAndDuplicates(t *testing.T) {
	raw := []byte(`{ "z": 1.0, "a": {"b": true, "a": 2}, "m": "hello\nworld" }`)
	got, err := Canonicalize(raw)
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	want := `{"a":{"a":2,"b":true},"m":"hello\nworld","z":1}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", string(got), want)
	}

	dup := []byte(`{"entries":[],"entries":[]}`)
	if err := ValidateJCS(dup); err == nil {
		t.Fatalf("expected error on duplicate object keys")
	}

	badUTF8 := []byte{'{', '"', 0xff, '"', ':', '1', '}'}
	if err := ValidateJCS(badUTF8); err == nil {
		t.Fatalf("expected error on invalid UTF-8")
	}
}

func TestURNAndAuthorityBinding(t *testing.T) {
	urn, err := BuildURN("HTTPS://Shop.Brand.COM:443/path", "commerce/a2a", "agent")
	if err != nil {
		t.Fatalf("BuildURN: %v", err)
	}
	if urn != "urn:air:shop.brand.com:commerce/a2a:agent" {
		t.Fatalf("unexpected URN %q", urn)
	}
	pub, name, kind, ok := ParseURN(urn)
	if !ok || pub != "shop.brand.com" || name != "commerce/a2a" || kind != "agent" {
		t.Fatalf("ParseURN mismatch: %v %q %q %q", ok, pub, name, kind)
	}
	if _, err := BuildURN("acme.com", "finance:trader", ""); err == nil {
		t.Fatalf("expected colon rejection in name")
	}
	if _, _, _, ok := ParseURN("urn:air:acme.com:a:b:c"); ok {
		t.Fatalf("expected >3 components to fail ParseURN")
	}

	// Exact domain binding (§4.5.1): subdomains MUST NOT align with apex.
	if !ContributorMatchesPublisher("did:web:acme.com", "acme.com") {
		t.Fatalf("expected did:web:acme.com to align with acme.com")
	}
	if !ContributorMatchesPublisher("spiffe://acme.com/ns/prod/sa/api", "acme.com") {
		t.Fatalf("expected spiffe://acme.com/... to align with acme.com")
	}
	if ContributorMatchesPublisher("spiffe://prod.acme.com/ns/prod/sa/api", "acme.com") {
		t.Fatalf("subdomain must NOT align with apex")
	}
	if ContributorMatchesPublisher("did:web:shop.acme.com", "acme.com") {
		t.Fatalf("subdomain DID must NOT align with apex")
	}
	if ContributorMatchesPublisher("spiffe://acme.com.evil.example/foo", "acme.com") {
		t.Fatalf("lookalike host must NOT align")
	}
}

func TestTrustManifestSignVerifyAndTamper(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	tm := TrustManifest{
		Contributor: "did:web:veloce.buyrail.store",
		Subject: &TrustSubject{
			Identifier: "urn:air:veloce.buyrail.store:commerce/a2a:agent",
			Type:       MediaTypeA2AAgentCard,
			URL:        "https://veloce.buyrail.store/.well-known/agent-card.json",
			Version:    "2026-08-25",
			Digest:     SHA256Digest([]byte(`{"name":"Veloce"}`)),
		},
		TrustSchema: &TrustSchema{
			Identifier:          "urn:example:trust:did-web-jws:v1",
			Version:             "1.0",
			GovernanceURI:       "https://buyrail.dev/trust/did-web-jws-v1",
			VerificationMethods: []string{"did:web"},
		},
	}
	if err := SignTrustManifest(priv, "did:web:veloce.buyrail.store#k1", &tm, now, time.Hour); err != nil {
		t.Fatalf("SignTrustManifest: %v", err)
	}
	if tm.Signature == nil || tm.Signature.Signer != tm.Contributor {
		t.Fatalf("expected signature.signer == contributor")
	}
	if err := VerifyTrustManifest(tm, &priv.PublicKey, now); err != nil {
		t.Fatalf("VerifyTrustManifest failed: %v", err)
	}

	// Tamper digest -> must fail.
	tampered := tm
	subj := *tm.Subject
	subj.Digest = SHA256Digest([]byte(`{"name":"Evil"}`))
	tampered.Subject = &subj
	if err := VerifyTrustManifest(tampered, &priv.PublicKey, now); err == nil {
		t.Fatalf("expected tampered manifest verification failure")
	}

	// Signer != contributor -> must fail.
	mismatch := tm
	sig := *tm.Signature
	sig.Signer = "did:web:evil.example"
	mismatch.Signature = &sig
	if err := VerifyTrustManifest(mismatch, &priv.PublicKey, now); err == nil {
		t.Fatalf("expected signer mismatch failure")
	}

	// Expired -> must fail.
	if err := VerifyTrustManifest(tm, &priv.PublicKey, now.Add(2*time.Hour)); err == nil {
		t.Fatalf("expected expired signature failure")
	}
}

func TestValidateManifestConformance(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tm := TrustManifest{
		Contributor: "did:web:veloce.buyrail.store",
		Subject: &TrustSubject{
			Identifier: "urn:air:veloce.buyrail.store:commerce/ucp:profile",
			Type:       MediaTypeUCPProfile,
			URL:        "https://veloce.buyrail.store/.well-known/ucp",
			Digest:     SHA256Digest([]byte("ok")),
		},
	}
	if err := SignTrustManifest(priv, "did:web:veloce.buyrail.store#k1", &tm, time.Now().UTC(), time.Hour); err != nil {
		t.Fatalf("SignTrustManifest: %v", err)
	}
	m := Manifest{
		SpecVersion: SpecVersion,
		Host: &HostInfo{
			DisplayName: "Veloce",
			Identifier:  "veloce.buyrail.store",
			URL:         "https://veloce.buyrail.store",
		},
		Entries: []Entry{{
			Context:               []any{BaseContextURL, map[string]string{"ucp": "https://example.org/ns/commerce/v1#"}},
			Identifier:            "urn:air:veloce.buyrail.store:commerce/ucp:profile",
			DisplayName:           "Veloce UCP Profile",
			Type:                  MediaTypeUCPProfile,
			URL:                   "https://veloce.buyrail.store/.well-known/ucp",
			Version:               "2026-08-25",
			UpdatedAt:             time.Now().UTC().Format(time.RFC3339),
			RepresentativeQueries: []string{"buy espresso beans in Seattle", "order whole bean coffee online"},
			TrustManifests:        []TrustManifest{tm},
			Extensions: map[string]any{
				"ucp:currencies": []string{"USD"},
			},
		}},
	}
	raw, err := MarshalCanonical(m)
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	rep := ValidateManifest(raw)
	if !rep.Valid || rep.ErrorCount != 0 || rep.WarningCount != 0 {
		t.Fatalf("expected 0 errors/warnings, got %+v", rep)
	}

	// Verify top-level ucp:currencies extension round-trips cleanly.
	if !strings.Contains(string(raw), `"ucp:currencies":["USD"]`) {
		t.Fatalf("expected ucp:currencies at top level, got %s", string(raw))
	}

	// Negative case: both url and data, unknown TrustManifest field, missing specVersion, duplicate (id, version).
	bad := []byte(`{
		"entries": [
			{
				"identifier": "https://example.com/bad",
				"type": "application/mcp-server-card+json",
				"url": "https://example.com/a",
				"data": {},
				"trustManifest": {},
				"trustManifests": [{"contributor": "did:web:example.com", "extraField": true}]
			},
			{
				"identifier": "https://example.com/bad",
				"type": "not-a-media-type",
				"url": "https://example.com/b"
			}
		]
	}`)
	badRep := ValidateManifest(bad)
	if badRep.Valid || badRep.ErrorCount < 4 || badRep.WarningCount < 3 {
		t.Fatalf("expected multiple errors and warnings on invalid manifest, got %+v", badRep)
	}
}

func TestSanitizeRepresentativeQueries(t *testing.T) {
	san := SanitizeRepresentativeQueries([]string{
		"  buy   coffee\nnow  ",
		"BUY COFFEE NOW",
		"2",
		"3",
		"4",
		"5",
		"6",
	})
	if len(san) != 5 || san[0] != "buy coffee now" {
		t.Fatalf("unexpected sanitized queries: %v", san)
	}
}
