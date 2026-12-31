// Tests Entry JSON extension handling, host normalization, Appendix C urn:air: URNs, and authority binding.

package ard

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCloneExtensionsAndEntryJSON(t *testing.T) {
	if CloneExtensions(nil) != nil {
		t.Fatalf("expected nil copy for nil map")
	}
	orig := map[string]any{"ucp:currency": "USD"}
	cloned := CloneExtensions(orig)
	orig["ucp:currency"] = "EUR"
	if cloned["ucp:currency"] != "USD" {
		t.Fatalf("CloneExtensions did not copy map")
	}

	// Empty extensions marshal cleanly.
	noExt := Entry{Identifier: "urn:air:a.example:x", Type: MediaTypeMCPServerCard, URL: "https://a.example/mcp"}
	raw, err := json.Marshal(noExt)
	if err != nil {
		t.Fatalf("Marshal noExt: %v", err)
	}
	if !strings.Contains(string(raw), `"identifier":"urn:air:a.example:x"`) {
		t.Fatalf("unexpected JSON: %s", string(raw))
	}

	// Colliding reserved keys, empty key, and nil values are dropped.
	withExt := Entry{
		Identifier: "urn:air:a.example:x",
		Type:       MediaTypeMCPServerCard,
		URL:        "https://a.example/mcp",
		Extensions: map[string]any{
			"identifier": "should-be-ignored",
			"type":       "should-be-ignored",
			"":           "ignored",
			"ucp:nil":    nil,
			"ucp:tier":   "gold",
		},
	}
	raw, err = json.Marshal(withExt)
	if err != nil {
		t.Fatalf("Marshal withExt: %v", err)
	}
	var roundTrip Entry
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("Unmarshal roundTrip: %v", err)
	}
	if roundTrip.Identifier != "urn:air:a.example:x" || roundTrip.Type != MediaTypeMCPServerCard {
		t.Fatalf("reserved keys were overwritten: %+v", roundTrip)
	}
	if roundTrip.Extensions["ucp:tier"] != "gold" || len(roundTrip.Extensions) != 1 {
		t.Fatalf("unexpected round-tripped extensions: %+v", roundTrip.Extensions)
	}
}

func TestNormalizePublisherHostURNAndDIDWeb(t *testing.T) {
	validHosts := map[string]string{
		"HTTPS://Shop.Brand.COM:443/path": "shop.brand.com",
		"example.com:8443":                "example.com",
		"example.com.":                    "example.com",
		"[::1]":                           "::1",
		"localhost":                       "localhost",
		"my-host.example.co":              "my-host.example.co",
	}
	for in, want := range validHosts {
		got, err := NormalizePublisherHost(in)
		if err != nil || got != want {
			t.Errorf("NormalizePublisherHost(%q) = (%q, %v), want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "   ", "singlelabel", "-bad.example", "bad-.example", "b_ad.example", strings.Repeat("a", 64) + ".example", "https://"} {
		if got, err := NormalizePublisherHost(bad); err == nil {
			t.Errorf("NormalizePublisherHost(%q) expected error, got %q", bad, got)
		}
	}

	if u, err := BuildURN("acme.com", "/svc/api/", ""); err != nil || u != "urn:air:acme.com:svc/api" {
		t.Fatalf("BuildURN without kind = (%q, %v)", u, err)
	}
	if u, err := BuildURN("acme.com", "svc/api", "agent"); err != nil || u != "urn:air:acme.com:svc/api:agent" {
		t.Fatalf("BuildURN with kind = (%q, %v)", u, err)
	}
	for _, args := range [][3]string{
		{"", "a", ""},
		{"::1", "a", ""},
		{"acme.com", "", ""},
		{"acme.com", "a:b", ""},
		{"acme.com", "a", "k:bad"},
	} {
		if _, err := BuildURN(args[0], args[1], args[2]); err == nil {
			t.Errorf("BuildURN(%v) expected error", args)
		}
	}

	if pub, name, kind, ok := ParseURN("urn:air:acme.com:svc"); !ok || pub != "acme.com" || name != "svc" || kind != "" {
		t.Fatalf("ParseURN 2-part mismatch: %v %q %q %q", ok, pub, name, kind)
	}
	for _, bad := range []string{"http://acme.com", "urn:air:acme.com", "urn:air::svc", "urn:air:acme.com:", "urn:air:acme.com:svc:", "urn:air:acme.com:a:b:c"} {
		if _, _, _, ok := ParseURN(bad); ok {
			t.Errorf("ParseURN(%q) expected ok=false", bad)
		}
	}

	if did, err := DIDWebFromHost("HTTPS://Shop.Example.COM."); err != nil || did != "did:web:shop.example.com" {
		t.Fatalf("DIDWebFromHost = (%q, %v)", did, err)
	}
	if _, err := DIDWebFromHost("bad host"); err == nil {
		t.Fatalf("DIDWebFromHost expected error on invalid host")
	}

	// ContributorMatchesPublisher variants.
	if !ContributorMatchesPublisher("did:web:127.0.0.1%3A8080:orgs:acme", "127.0.0.1") {
		t.Fatalf("expected percent-encoded port did:web to match publisher")
	}
	if !ContributorMatchesPublisher("https://acme.com/identity", "acme.com") {
		t.Fatalf("expected https contributor to match")
	}
	if !ContributorMatchesPublisher("http://localhost:8080/id", "localhost") {
		t.Fatalf("expected http contributor to match")
	}
	if ContributorMatchesPublisher("ftp://acme.com/id", "acme.com") {
		t.Fatalf("expected ftp scheme to be rejected")
	}
	if ContributorMatchesPublisher("", "acme.com") || ContributorMatchesPublisher("did:web:acme.com", "") {
		t.Fatalf("expected empty inputs to return false")
	}

	// SanitizeRepresentativeQueries control characters, empty entries, and truncation.
	long := strings.Repeat("x", MaxRepresentativeQueryLen+25)
	got := SanitizeRepresentativeQueries([]string{"\x00\x01", "a\tb\nc", long})
	if len(got) != 2 || got[0] != "a b c" || len(got[1]) != MaxRepresentativeQueryLen {
		t.Fatalf("unexpected sanitized output: %v (len[1]=%d)", got, len(got[1]))
	}
}
