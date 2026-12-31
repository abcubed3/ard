// Tests did:web resolution, §4.5.1 trust manifest verification, SafeFetchBytes, and PreflightDomain probes.

package ard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestResolveDIDWebURL(t *testing.T) {
	cases := []struct {
		did           string
		allowLoopback bool
		want          string
		wantErr       bool
	}{
		{"did:web:example.com", false, "https://example.com/.well-known/did.json", false},
		{"did:web:example.com:orgs:acme", false, "https://example.com/orgs/acme/did.json", false},
		{"did:web:localhost%3A8080", true, "http://localhost:8080/.well-known/did.json", false},
		{"did:web:localhost%3A8080", false, "https://localhost:8080/.well-known/did.json", false},
		{"did:key:z123", false, "", true},
		{"did:web:", false, "", true},
		{"did:web:example.com:..:secret", false, "", true},
		{"did:web:example.com::empty", false, "", true},
	}
	for _, tc := range cases {
		got, err := resolveDIDWebURL(tc.did, tc.allowLoopback)
		if tc.wantErr {
			if err == nil {
				t.Errorf("resolveDIDWebURL(%q) expected error, got %q", tc.did, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("resolveDIDWebURL(%q, %v) = (%q, %v), want %q", tc.did, tc.allowLoopback, got, err, tc.want)
		}
	}
}

func TestExtractJWSKidAndMatchingDIDPublicKeys(t *testing.T) {
	priv1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	priv2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jws, err := SignES256JWS(priv1, TrustManifestJWSTyp, "did:web:a.example#k1", []byte(`{}`))
	if err != nil {
		t.Fatalf("SignES256JWS: %v", err)
	}
	if kid := extractJWSKid(jws); kid != "did:web:a.example#k1" {
		t.Fatalf("extractJWSKid = %q, want did:web:a.example#k1", kid)
	}
	for _, bad := range []string{"bad", "!!!.b.c", base64.RawURLEncoding.EncodeToString([]byte(`{`)) + ".b.c"} {
		if kid := extractJWSKid(bad); kid != "" {
			t.Errorf("extractJWSKid(%q) = %q, want empty", bad, kid)
		}
	}

	doc := DIDDocument{
		ID: "did:web:a.example",
		VerificationMethod: []DIDVerificationMethod{
			{ID: "did:web:a.example#k1", Type: "JsonWebKey2020", PublicKeyJWK: JWKFromECPublicKey(&priv1.PublicKey, "k1")},
			{ID: "did:web:a.example#k2", Type: "JsonWebKey2020", PublicKeyJWK: JWKFromECPublicKey(&priv2.PublicKey, "k2")},
			{ID: "did:web:a.example#k3", Type: "Ed25519VerificationKey2020", PublicKeyJWK: JWKFromECPublicKey(&priv1.PublicKey, "k3")},
			{ID: "did:web:a.example#k4", Type: "JsonWebKey2020", PublicKeyJWK: map[string]any{"kty": "RSA"}},
		},
	}
	if got := matchingDIDPublicKeys(doc, "did:web:a.example#k1"); len(got) != 1 {
		t.Fatalf("exact match got %d keys, want 1", len(got))
	}
	if got := matchingDIDPublicKeys(doc, "k2"); len(got) != 1 {
		t.Fatalf("suffix match got %d keys, want 1", len(got))
	}
	if got := matchingDIDPublicKeys(doc, ""); len(got) != 2 {
		t.Fatalf("empty kid got %d keys, want 2 valid JsonWebKey2020 keys", len(got))
	}
}

func TestSafeFetchBytes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			if r.Header.Get("If-None-Match") == `"v1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"v1"`)
			_, _ = w.Write([]byte("hello"))
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("a", 64)))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	body, hdr, err := SafeFetchBytes(ctx, srv.Client(), srv.URL+"/ok", 1024, "")
	if err != nil || string(body) != "hello" || hdr.Get("ETag") != `"v1"` {
		t.Fatalf("SafeFetchBytes ok = (%q, %v, %v)", string(body), hdr, err)
	}
	if _, _, err := SafeFetchBytes(ctx, srv.Client(), srv.URL+"/ok", 1024, `"v1"`); !errors.Is(err, errNotModified) {
		t.Fatalf("expected errNotModified, got %v", err)
	}
	if _, _, err := SafeFetchBytes(ctx, srv.Client(), srv.URL+"/missing", 1024, ""); err == nil {
		t.Fatalf("expected error on 404")
	}
	if _, _, err := SafeFetchBytes(ctx, srv.Client(), srv.URL+"/big", 16, ""); err == nil {
		t.Fatalf("expected error when body exceeds maxBytes")
	}
}

func TestVerifyEntryTrustAndErrorBranches(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	pubPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey pub: %v", err)
	}
	tpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey tp: %v", err)
	}
	otherPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey other: %v", err)
	}

	var pubDID, tpDID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case WellKnownDIDPath:
			doc := BuildDIDDocument(pubDID, []DIDKeyInput{{KeyID: "k1", PublicKeyJWK: JWKFromECPublicKey(&pubPriv.PublicKey, "k1")}})
			_ = json.NewEncoder(w).Encode(doc)
		case "/auditor/did.json":
			doc := BuildDIDDocument(tpDID, []DIDKeyInput{{KeyID: "a1", PublicKeyJWK: JWKFromECPublicKey(&tpPriv.PublicKey, "a1")}})
			_ = json.NewEncoder(w).Encode(doc)
		case "/wrong-id/did.json":
			doc := BuildDIDDocument("did:web:someone-else.example", []DIDKeyInput{{KeyID: "k1", PublicKeyJWK: JWKFromECPublicKey(&pubPriv.PublicKey, "k1")}})
			_ = json.NewEncoder(w).Encode(doc)
		case "/bad-json/did.json":
			_, _ = w.Write([]byte("{invalid"))
		case "/no-key/did.json":
			doc := BuildDIDDocument(strings.TrimSuffix(pubDID, "")+":no-key", nil)
			_ = json.NewEncoder(w).Encode(doc)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	encodedHost := strings.ReplaceAll(u.Host, ":", "%3A") // 127.0.0.1%3A<port>
	pubDID = "did:web:" + encodedHost
	tpDID = "did:web:" + encodedHost + ":auditor"

	pubTM := TrustManifest{
		Contributor: pubDID,
		Subject: &TrustSubject{
			Identifier: "urn:air:127.0.0.1:commerce/shop:agent",
			Type:       MediaTypeMCPServerCard,
		},
	}
	if err := SignTrustManifest(pubPriv, pubDID+"#k1", &pubTM, now, time.Hour); err != nil {
		t.Fatalf("SignTrustManifest pub: %v", err)
	}
	tpTM := TrustManifest{
		Contributor: tpDID,
		Attestations: []TrustAttestation{
			{Type: "urn:example:att:soc2", URI: "https://auditor.example/soc2"},
		},
	}
	if err := SignTrustManifest(tpPriv, tpDID+"#a1", &tpTM, now, time.Hour); err != nil {
		t.Fatalf("SignTrustManifest tp: %v", err)
	}

	entry := Entry{
		Identifier:     "urn:air:127.0.0.1:commerce/shop:agent",
		Type:           MediaTypeMCPServerCard,
		TrustManifests: []TrustManifest{pubTM, tpTM},
	}

	res := VerifyEntryTrustWithOptions(ctx, entry, TrustVerifyOptions{
		HTTPClient:    srv.Client(),
		AllowLoopback: true,
		OriginHost:    "127.0.0.1",
		Now:           now,
	})
	if !res.PublisherVerified || res.Squatted {
		t.Fatalf("unexpected happy-path trust result: %+v", res)
	}
	if len(res.VerifiedContributors) != 2 || len(res.VerifiedAttestations) != 1 {
		t.Fatalf("unexpected verified lists: %+v", res)
	}

	// Third-party contributor (host differs from publisher URN host) sets ThirdPartyVerified.
	tpRes := VerifyEntryTrustWithOptions(ctx, Entry{
		Identifier:     "urn:air:brand.example:commerce/shop:agent",
		Type:           MediaTypeMCPServerCard,
		TrustManifests: []TrustManifest{tpTM},
	}, TrustVerifyOptions{
		HTTPClient:    srv.Client(),
		AllowLoopback: true,
		OriginHost:    "brand.example",
		Now:           now,
	})
	if tpRes.PublisherVerified || !tpRes.ThirdPartyVerified || tpRes.Squatted {
		t.Fatalf("unexpected third-party trust result: %+v", tpRes)
	}

	// Default VerifyEntryTrust (allowLoopback=false) blocks loopback DID URL.
	blockedRes := VerifyEntryTrust(ctx, entry, srv.Client(), now)
	if blockedRes.PublisherVerified || len(blockedRes.Issues) == 0 {
		t.Fatalf("expected SSRF issues when allowLoopback=false, got %+v", blockedRes)
	}

	// Squatted origin when OriginHost != publisher without verified publisher manifest.
	squatRes := VerifyEntryTrustWithOptions(ctx, Entry{
		Identifier: "urn:air:brand.example:commerce/shop:agent",
		Type:       MediaTypeMCPServerCard,
	}, TrustVerifyOptions{
		HTTPClient:    srv.Client(),
		AllowLoopback: true,
		OriginHost:    "evil.example",
		Now:           now,
	})
	if !squatRes.Squatted {
		t.Fatalf("expected Squatted=true, got %+v", squatRes)
	}

	// Exercise validation error branches on TrustManifest entries.
	badSigTM := TrustManifest{Contributor: pubDID}
	_ = SignTrustManifest(otherPriv, pubDID+"#k1", &badSigTM, now, time.Hour)
	wrongIDTM := TrustManifest{Contributor: pubDID + ":wrong-id"}
	_ = SignTrustManifest(pubPriv, pubDID+":wrong-id#k1", &wrongIDTM, now, time.Hour)
	badJSONTM := TrustManifest{Contributor: pubDID + ":bad-json"}
	_ = SignTrustManifest(pubPriv, pubDID+":bad-json#k1", &badJSONTM, now, time.Hour)
	noKeyTM := TrustManifest{Contributor: pubDID + ":no-key"}
	_ = SignTrustManifest(pubPriv, pubDID+":no-key#k1", &noKeyTM, now, time.Hour)
	missing404TM := TrustManifest{Contributor: pubDID + ":missing"}
	_ = SignTrustManifest(pubPriv, pubDID+":missing#k1", &missing404TM, now, time.Hour)

	errEntry := Entry{
		Identifier: "urn:air:127.0.0.1:commerce/shop:agent",
		Type:       MediaTypeMCPServerCard,
		TrustManifests: []TrustManifest{
			{},
			{Contributor: pubDID},
			{Contributor: pubDID, Signature: &TrustSignature{Signer: "did:web:other.example"}},
			{Contributor: "did:key:z123", Signature: &TrustSignature{Signer: "did:key:z123"}},
			missing404TM,
			badJSONTM,
			wrongIDTM,
			noKeyTM,
			badSigTM,
		},
	}
	errRes := VerifyEntryTrustWithOptions(ctx, errEntry, TrustVerifyOptions{
		HTTPClient:    srv.Client(),
		AllowLoopback: true,
		OriginHost:    "127.0.0.1",
		Now:           now,
	})
	if len(errRes.Issues) < 9 {
		t.Fatalf("expected >= 9 issues covering all error branches, got %d: %+v", len(errRes.Issues), errRes.Issues)
	}
}

func TestPreflightHelpersAndFullProbes(t *testing.T) {
	grades := map[int]string{95: "A", 80: "B", 65: "C", 45: "D", 10: "F"}
	for score, want := range grades {
		if got := readinessGrade(score); got != want {
			t.Errorf("readinessGrade(%d) = %q, want %q", score, got, want)
		}
	}
	if got := stringField(nil, "a"); got != "" {
		t.Fatalf("stringField(nil) = %q", got)
	}
	if got := stringField(map[string]any{"a": " hi "}, "a"); got != "hi" {
		t.Fatalf("stringField = %q, want hi", got)
	}
	uniq := appendUniqueStrings([]string{"a"}, "a", "", "b", "c", "b")
	if len(uniq) != 3 {
		t.Fatalf("appendUniqueStrings = %v, want 3 items", uniq)
	}

	if _, err := PreflightDomain(context.Background(), "", PreflightOptions{}); err == nil {
		t.Fatalf("expected invalid domain error")
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	did := "did:web:127.0.0.1"
	doc := BuildDIDDocument(did, []DIDKeyInput{{KeyID: "k1", PublicKeyJWK: JWKFromECPublicKey(&priv.PublicKey, "k1")}})
	tm := TrustManifest{Contributor: did}
	_ = SignTrustManifest(priv, did+"#k1", &tm, time.Now().UTC(), time.Hour)
	manifestBytes, _ := MarshalCanonical(Manifest{
		SpecVersion: SpecVersion,
		Entries: []Entry{{
			Identifier:            "urn:air:127.0.0.1:commerce/shop:agent",
			DisplayName:           "Shop",
			Type:                  MediaTypeMCPServerCard,
			URL:                   "https://127.0.0.1" + WellKnownMCPServerCardPath,
			RepresentativeQueries: []string{"buy shop items", "order from shop"},
			TrustManifests:        []TrustManifest{tm},
		}},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Link", `</.well-known/ai-catalog.json>; rel="ai-catalog"`)
			_, _ = w.Write([]byte("<html></html>"))
		case WellKnownAICatalogPath, WellKnownARDPath:
			w.Header().Set("Content-Type", MediaTypeAICatalog)
			_, _ = w.Write(manifestBytes)
		case WellKnownMCPServerCardPath:
			w.Header().Set("Content-Type", MediaTypeMCPServerCard)
			_, _ = w.Write([]byte(`{"name":"Shop","endpoint":"https://127.0.0.1/mcp"}`))
		case WellKnownDIDPath:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(doc)
		case "/robots.txt":
			_, _ = w.Write([]byte("User-agent: *\nAgentmap: /.well-known/ai-catalog.json\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rep, err := PreflightDomain(context.Background(), "127.0.0.1", PreflightOptions{
		HTTPClient:    srv.Client(),
		AllowLoopback: true,
		BaseURL:       srv.URL,
		TXTLookup: func(context.Context, string) ([]string, error) {
			return []string{"v=ard1; url=/.well-known/ai-catalog.json"}, nil
		},
		ExtraProbes: []PreflightProbe{
			{MaxPoints: 10, Run: func(context.Context, string, *http.Client) (PreflightCheck, int) {
				return PreflightCheck{ID: "custom", Label: "Custom", Status: "pass", Detail: "ok"}, 10
			}},
		},
	})
	if err != nil {
		t.Fatalf("PreflightDomain: %v", err)
	}
	if rep.ReadinessScore <= 0 || rep.Grade == "" {
		t.Fatalf("unexpected preflight score/grade: %d %q", rep.ReadinessScore, rep.Grade)
	}
}
