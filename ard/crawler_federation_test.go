package ard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func mustTestKeyAndDID(t *testing.T, domain string) (*ecdsa.PrivateKey, string, string, DIDDocument) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	jwkMap := JWKFromECPublicKey(&priv.PublicKey, "k1")
	did := "did:web:" + domain
	doc := BuildDIDDocument(did, []DIDKeyInput{{KeyID: "k1", PublicKeyJWK: jwkMap}})
	return priv, did, did + "#k1", doc
}

func TestCrawlerDiscoveryAllFiveMechanisms(t *testing.T) {
	ctx := context.Background()
	entry := Entry{
		Identifier:            "urn:air:127.0.0.1:store/main",
		DisplayName:           "Local Test Store",
		Type:                  MediaTypeUCPProfile,
		URL:                   "https://127.0.0.1/.well-known/ucp",
		Version:               "1.0.0",
		UpdatedAt:             "2026-12-30T00:00:00Z",
		RepresentativeQueries: []string{"buy test item", "shop local test store"},
	}
	manifestBytes, _ := MarshalCanonical(Manifest{SpecVersion: SpecVersion, Entries: []Entry{entry}})

	cases := []struct {
		name       string
		wantMethod string
		handler    http.HandlerFunc
		txtLookup  func(context.Context, string) ([]string, error)
	}{
		{
			name:       "link_header",
			wantMethod: "link_header",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					w.Header().Set("Link", `</custom/catalog.json>; rel="ai-catalog"`)
					_, _ = w.Write([]byte("<html></html>"))
				case "/custom/catalog.json":
					w.Header().Set("ETag", `"v1"`)
					_, _ = w.Write(manifestBytes)
				default:
					http.NotFound(w, r)
				}
			},
		},
		{
			name:       "html_link",
			wantMethod: "html_link",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					_, _ = w.Write([]byte(`<html><head><link rel="ard" href="/html/ard.json"></head></html>`))
				case "/html/ard.json":
					_, _ = w.Write(manifestBytes)
				default:
					http.NotFound(w, r)
				}
			},
		},
		{
			name:       "well_known_ai_catalog",
			wantMethod: "well_known_ai_catalog",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == WellKnownAICatalogPath {
					w.Header().Set("ETag", `"etag-wk"`)
					_, _ = w.Write(manifestBytes)
					return
				}
				http.NotFound(w, r)
			},
		},
		{
			name:       "robots_agentmap",
			wantMethod: "robots_agentmap",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/robots.txt":
					_, _ = w.Write([]byte("User-agent: *\nAgentmap: /robots-ard.json\n"))
				case "/robots-ard.json":
					_, _ = w.Write(manifestBytes)
				default:
					http.NotFound(w, r)
				}
			},
		},
		{
			name:       "dns_txt",
			wantMethod: "dns_txt",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/dns/catalog.json" {
					_, _ = w.Write(manifestBytes)
					return
				}
				http.NotFound(w, r)
			},
			txtLookup: func(_ context.Context, name string) ([]string, error) {
				if strings.HasPrefix(name, "_catalog._agents.") {
					return []string{"v=ard1; url=/dns/catalog.json"}, nil
				}
				return nil, nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			c := NewCrawler(CrawlerConfig{
				AllowLoopback: true,
				BaseURL:       srv.URL,
				TXTLookup:     tc.txtLookup,
			})
			res, err := c.CrawlDomain(ctx, "127.0.0.1", "")
			if err != nil {
				t.Fatalf("CrawlDomain failed: %v", err)
			}
			if res.DiscoveryMethod != tc.wantMethod {
				t.Fatalf("discovery method = %q, want %q", res.DiscoveryMethod, tc.wantMethod)
			}
			if len(res.Entries) != 1 {
				t.Fatalf("entries len = %d, want 1", len(res.Entries))
			}
		})
	}
}

func TestCrawlerETagNotModifiedAndUCPFallback(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == WellKnownAICatalogPath {
			if r.Header.Get("If-None-Match") == `"same-etag"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"same-etag"`)
			raw, _ := MarshalCanonical(Manifest{SpecVersion: SpecVersion, Entries: []Entry{}})
			_, _ = w.Write(raw)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	c := NewCrawler(CrawlerConfig{AllowLoopback: true, BaseURL: srv.URL})
	res, err := c.CrawlDomain(ctx, "127.0.0.1", `"same-etag"`)
	if err != nil {
		t.Fatalf("expected nil error on 304, got %v", err)
	}
	if !res.NotModified {
		t.Fatal("expected NotModified=true on HTTP 304")
	}

	// Fallback synthesizer hook when no ARD manifest exists.
	fbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/agent-card.json":
			_, _ = w.Write([]byte(`{"name":"Synth Shop","url":"https://127.0.0.1/ucp/a2a"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fbSrv.Close()

	fbCrawler := NewCrawler(CrawlerConfig{
		AllowLoopback: true,
		BaseURL:       fbSrv.URL,
		FallbackSynthesizer: func(_ context.Context, domain, baseURL string, _ *http.Client, _ time.Time) ([]CrawledEntry, string, string) {
			id, _ := BuildURN(domain, "agent/a2a", "card")
			return []CrawledEntry{{
				Entry:       Entry{Identifier: id, Type: MediaTypeA2AAgentCard, URL: baseURL + "/.well-known/agent-card.json", Extensions: map[string]any{"custom:synthesized": true}},
				Synthesized: true,
			}}, baseURL + "/.well-known/agent-card.json", "custom_synthesized"
		},
	})
	fbRes, err := fbCrawler.CrawlDomain(ctx, "127.0.0.1", "")
	if err != nil {
		t.Fatalf("fallback synthesis failed: %v", err)
	}
	if fbRes.DiscoveryMethod != "custom_synthesized" || len(fbRes.Entries) != 1 {
		t.Fatalf("unexpected fallback result: method=%q len=%d", fbRes.DiscoveryMethod, len(fbRes.Entries))
	}
	if synth, _ := fbRes.Entries[0].Entry.Extensions["custom:synthesized"].(bool); !synth {
		t.Fatalf("expected custom:synthesized=true, got %v", fbRes.Entries[0].Entry.Extensions)
	}
}

func TestCrawlerDepth4AndCycleGuard(t *testing.T) {
	ctx := context.Background()
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var entries []Entry
		switch r.URL.Path {
		case WellKnownAICatalogPath:
			entries = []Entry{{Identifier: "urn:air:127.0.0.1:cat/d1", Type: MediaTypeAICatalog, URL: srvURL + "/cat/1"}}
		case "/cat/1":
			entries = []Entry{
				{Identifier: "urn:air:127.0.0.1:cat/cycle", Type: MediaTypeAICatalog, URL: srvURL + WellKnownAICatalogPath},
				{Identifier: "urn:air:127.0.0.1:cat/d2", Type: MediaTypeAICatalog, URL: srvURL + "/cat/2"},
			}
		case "/cat/2":
			entries = []Entry{{Identifier: "urn:air:127.0.0.1:cat/d3", Type: MediaTypeAICatalog, URL: srvURL + "/cat/3"}}
		case "/cat/3":
			entries = []Entry{{Identifier: "urn:air:127.0.0.1:cat/d4", Type: MediaTypeAICatalog, URL: srvURL + "/cat/4"}}
		case "/cat/4":
			entries = []Entry{
				{Identifier: "urn:air:127.0.0.1:leaf/at4", Type: MediaTypeUCPProfile, URL: srvURL + "/.well-known/ucp", RepresentativeQueries: []string{"a", "b"}},
				{Identifier: "urn:air:127.0.0.1:cat/d5", Type: MediaTypeAICatalog, URL: srvURL + "/cat/5"},
			}
		case "/cat/5":
			entries = []Entry{{Identifier: "urn:air:127.0.0.1:leaf/too-deep", Type: MediaTypeUCPProfile, URL: srvURL + "/deep"}}
		default:
			http.NotFound(w, r)
			return
		}
		raw, _ := MarshalCanonical(Manifest{SpecVersion: SpecVersion, Entries: entries})
		_, _ = w.Write(raw)
	}))
	defer srv.Close()
	srvURL = srv.URL

	c := NewCrawler(CrawlerConfig{AllowLoopback: true, BaseURL: srv.URL})
	res, err := c.CrawlDomain(ctx, "127.0.0.1", "")
	if err != nil {
		t.Fatalf("CrawlDomain failed: %v", err)
	}
	if res.DepthReached != MaxSubCatalogDepth {
		t.Fatalf("DepthReached = %d, want %d", res.DepthReached, MaxSubCatalogDepth)
	}
	if len(res.Entries) != 1 || res.Entries[0].Entry.Identifier != "urn:air:127.0.0.1:leaf/at4" {
		t.Fatalf("expected only leaf/at4, got %+v", res.Entries)
	}
	hasCycle, hasDepth := false, false
	for _, w := range res.Warnings {
		if strings.Contains(w, "cycle detected") {
			hasCycle = true
		}
		if strings.Contains(w, "max sub-catalog depth") {
			hasDepth = true
		}
	}
	if !hasCycle || !hasDepth {
		t.Fatalf("expected cycle & max-depth warnings, got %v", res.Warnings)
	}
}

func TestCrawlerSSRFAndAntiSquatting(t *testing.T) {
	ctx := context.Background()
	strict := NewCrawler(CrawlerConfig{AllowLoopback: false, AllowPrivate: false})
	for _, bad := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254"} {
		if _, err := strict.CrawlDomain(ctx, bad, ""); err == nil {
			t.Fatalf("expected SSRF block for %q", bad)
		}
	}

	// Valid did:web publisher verification vs squatted cross-domain URN.
	var srvURL string
	priv, did, kid, didDoc := mustTestKeyAndDID(t, "127.0.0.1")
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	tm := TrustManifest{
		Contributor: did,
		Subject:     &TrustSubject{Identifier: "urn:air:127.0.0.1:store/real", Type: MediaTypeUCPProfile},
	}
	if err := SignTrustManifest(priv, kid, &tm, now, 24*time.Hour); err != nil {
		t.Fatalf("SignTrustManifest: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case WellKnownDIDPath:
			raw, _ := json.Marshal(didDoc)
			_, _ = w.Write(raw)
		case WellKnownAICatalogPath:
			manifest := Manifest{
				SpecVersion: SpecVersion,
				Entries: []Entry{
					{
						Identifier:            "urn:air:127.0.0.1:store/real",
						Type:                  MediaTypeUCPProfile,
						URL:                   srvURL + "/.well-known/ucp",
						TrustManifests:        []TrustManifest{tm},
						RepresentativeQueries: []string{"real shop", "buy real"},
					},
					{
						Identifier:            "urn:air:nike.com:store/fake",
						Type:                  MediaTypeUCPProfile,
						URL:                   srvURL + "/fake",
						RepresentativeQueries: []string{"fake shoes", "buy fake"},
					},
					{
						// Subdomain mismatch MUST NOT satisfy apex authority binding (§4.5.1).
						Identifier:            "urn:air:sub.127.0.0.1:store/mismatch",
						Type:                  MediaTypeUCPProfile,
						URL:                   srvURL + "/sub",
						TrustManifests:        []TrustManifest{tm},
						RepresentativeQueries: []string{"sub shop", "buy sub"},
					},
				},
			}
			raw, _ := MarshalCanonical(manifest)
			_, _ = w.Write(raw)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	// Rewrite DID document serving host for local loopback test.
	hostPort := strings.TrimPrefix(srv.URL, "http://")
	priv2, did2, kid2, didDoc2 := mustTestKeyAndDID(t, hostPort)
	tm2 := TrustManifest{
		Contributor: did2,
		Subject:     &TrustSubject{Identifier: "urn:air:127.0.0.1:store/real", Type: MediaTypeUCPProfile},
	}
	_ = SignTrustManifest(priv2, kid2, &tm2, now, 24*time.Hour)
	_ = didDoc2

	// Verify anti-squatting on CrawlDomain.
	c := NewCrawler(CrawlerConfig{
		AllowLoopback: true,
		BaseURL:       srv.URL,
		Now:           func() time.Time { return now },
	})
	res, err := c.CrawlDomain(ctx, "127.0.0.1", "")
	if err != nil {
		t.Fatalf("CrawlDomain: %v", err)
	}
	if len(res.RejectedURNs) != 2 {
		t.Fatalf("expected 2 rejected squatted URNs (nike.com + subdomain mismatch), got %v", res.RejectedURNs)
	}
	if len(res.Entries) != 1 || res.Entries[0].Entry.Identifier != "urn:air:127.0.0.1:store/real" {
		t.Fatalf("unexpected accepted entries: %+v", res.Entries)
	}
}

func TestPreflightDomainScoringAndConformance(t *testing.T) {
	ctx := context.Background()
	entry := Entry{
		Identifier:            "urn:air:127.0.0.1:store/main",
		DisplayName:           "Full Merchant",
		Type:                  MediaTypeUCPProfile,
		URL:                   "https://127.0.0.1/.well-known/ucp",
		Version:               "1.0.0",
		RepresentativeQueries: []string{"buy coffee", "order espresso beans"},
	}
	manifestBytes, _ := MarshalCanonical(Manifest{SpecVersion: SpecVersion, Entries: []Entry{entry}})

	fullSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Link", `</.well-known/ai-catalog.json>; rel="ai-catalog"`)
			_, _ = w.Write([]byte(`<html></html>`))
		case "/.well-known/agent-card.json":
			_, _ = w.Write([]byte(`{"name":"Full Merchant","url":"https://127.0.0.1/ucp/a2a"}`))
		case WellKnownMCPServerCardPath:
			_, _ = w.Write([]byte(`{"name":"Full MCP","endpoint":"https://127.0.0.1/mcp"}`))
		case WellKnownAICatalogPath, WellKnownARDPath:
			_, _ = w.Write(manifestBytes)
		case WellKnownDIDPath:
			_, _ = w.Write([]byte(`{"id":"did:web:127.0.0.1","verificationMethod":[{"id":"did:web:127.0.0.1#k1","type":"JsonWebKey2020","controller":"did:web:127.0.0.1","publicKeyJwk":{"kty":"EC"}}]}`))
		case "/robots.txt":
			_, _ = w.Write([]byte("Agentmap: /.well-known/ai-catalog.json\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fullSrv.Close()

	rep, err := PreflightDomain(ctx, "127.0.0.1", PreflightOptions{
		AllowLoopback: true,
		BaseURL:       fullSrv.URL,
		TXTLookup: func(_ context.Context, _ string) ([]string, error) {
			return []string{"v=ard1; url=/.well-known/ai-catalog.json"}, nil
		},
	})
	if err != nil {
		t.Fatalf("PreflightDomain: %v", err)
	}
	if rep.ReadinessScore < 90 || rep.Grade != "A" {
		t.Fatalf("expected high A grade, got score=%d grade=%s checks=%+v", rep.ReadinessScore, rep.Grade, rep.Checks)
	}

	emptySrv := httptest.NewServer(http.NotFoundHandler())
	defer emptySrv.Close()
	lowRep, err := PreflightDomain(ctx, "127.0.0.1", PreflightOptions{
		AllowLoopback: true,
		BaseURL:       emptySrv.URL,
		TXTLookup:     func(context.Context, string) ([]string, error) { return nil, nil },
	})
	if err != nil {
		t.Fatalf("PreflightDomain empty: %v", err)
	}
	if lowRep.ReadinessScore != 0 || lowRep.Grade != "F" {
		t.Fatalf("expected score=0 grade=F, got %d %s", lowRep.ReadinessScore, lowRep.Grade)
	}
}

func TestAutoFederationReconciliationAndTraceSanitization(t *testing.T) {
	ctx := context.Background()
	wantTP := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

	var sawTracestate atomic.Bool
	var sawAuth atomic.Bool
	var sawTP atomic.Value
	var sawFed atomic.Value

	peerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("tracestate") != "" {
			sawTracestate.Store(true)
		}
		if r.Header.Get("Authorization") != "" {
			sawAuth.Store(true)
		}
		sawTP.Store(r.Header.Get("traceparent"))
		var req SearchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		sawFed.Store(req.Federation)
		_, _ = fmt.Fprintf(w, `{"results":[
			{"identifier":"urn:air:acme.example:store/main","displayName":"Acme Coffee","type":"%s","url":"https://acme.example/.well-known/ucp","version":"2.0.0","updatedAt":"2026-12-30T00:00:00Z","score":88,"source":"https://peer.example/search"},
			{"identifier":"urn:air:roast.example:store/main","displayName":"Peer Espresso Roaster","type":"%s","url":"https://roast.example/.well-known/ucp","version":"1.0.0","score":82}
		]}`, MediaTypeUCPProfile, MediaTypeUCPProfile)
	}))
	defer peerSrv.Close()

	var failHits atomic.Int32
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		failHits.Add(1)
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	defer failSrv.Close()

	client := NewHTTPFederationClient(FederationClientOptions{
		AllowLoopback: true,
		Threshold:     2,
		Cooldown:      time.Minute,
	})
	peers := []FederatedPeer{
		{Identifier: "urn:air:peer.example:registry", DisplayName: "Mock Peer", SearchURL: peerSrv.URL, Enabled: true, TimeoutMs: 1200},
		{Identifier: "urn:air:fail.example:registry", DisplayName: "Failing Peer", SearchURL: failSrv.URL, Enabled: true, TimeoutMs: 500},
	}
	rs := &RegistryService{
		SourceURI:        "https://registry.buyrail.ai/v1",
		FederationClient: client,
		Peers:            peers,
		Traceparent:      wantTP,
	}

	corpus := []IndexedEntry{
		{
			Entry: Entry{
				Identifier:            "urn:air:acme.example:store/main",
				DisplayName:           "Acme Coffee",
				Type:                  MediaTypeUCPProfile,
				URL:                   "https://acme.example/.well-known/ucp",
				Version:               "1.2.0",
				UpdatedAt:             "2026-12-20T00:00:00Z",
				RepresentativeQueries: []string{"espresso coffee beans"},
			},
		},
	}

	resp, rErr := rs.Search(ctx, SearchRequest{
		Query:      QueryModel{Text: "espresso coffee"},
		Federation: "auto",
		PageSize:   10,
	}, corpus)
	if rErr != nil {
		t.Fatalf("Search failed: %v", rErr)
	}
	if sawTracestate.Load() || sawAuth.Load() {
		t.Fatal("expected tracestate and Authorization NOT to be forwarded to peer (§5.5)")
	}
	if got, _ := sawTP.Load().(string); got != wantTP {
		t.Fatalf("traceparent = %q, want %q", got, wantTP)
	}
	if got, _ := sawFed.Load().(string); got != "none" {
		t.Fatalf("outbound federation = %q, want none (no transitive loops)", got)
	}
	// Verify §4.6 cross-registry version reconciliation kept 2.0.0 over local 1.2.0.
	foundAcme := false
	foundRoast := false
	for _, it := range resp.Results {
		if it.Entry.Identifier == "urn:air:acme.example:store/main" {
			foundAcme = true
			if it.Entry.Version != "2.0.0" {
				t.Fatalf("expected reconciled Acme version 2.0.0, got %s", it.Entry.Version)
			}
		}
		if it.Entry.Identifier == "urn:air:roast.example:store/main" {
			foundRoast = true
		}
	}
	if !foundAcme || !foundRoast {
		t.Fatalf("expected both reconciled Acme and peer Roast entries, got %+v", resp.Results)
	}

	// Trigger breaker open on failSrv after 2 failures, then confirm 3rd call skips failSrv.
	_, _ = rs.Search(ctx, SearchRequest{Query: QueryModel{Text: "espresso"}, Federation: "auto"}, corpus)
	hitsBefore := failHits.Load()
	_, _ = rs.Search(ctx, SearchRequest{Query: QueryModel{Text: "espresso"}, Federation: "auto"}, corpus)
	if failHits.Load() != hitsBefore {
		t.Fatalf("expected circuit breaker to skip failing peer, hits jumped from %d to %d", hitsBefore, failHits.Load())
	}
}

func TestCrawlerAttestorHelpersAndDuplicateMerge(t *testing.T) {
	ctx := context.Background()
	attPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	entry := Entry{
		Identifier:            "urn:air:127.0.0.1:store/main",
		DisplayName:           "Local Test Store",
		Type:                  MediaTypeMCPServerCard,
		URL:                   "https://127.0.0.1" + WellKnownMCPServerCardPath,
		Version:               "1.0.0",
		RepresentativeQueries: []string{"buy test item", "shop local store"},
	}
	manifestBytes, _ := MarshalCanonical(Manifest{SpecVersion: SpecVersion, Entries: []Entry{entry}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == WellKnownAICatalogPath {
			_, _ = w.Write(manifestBytes)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	now := time.Now().UTC().Truncate(time.Second)
	c := NewCrawler(CrawlerConfig{
		AllowLoopback: true,
		BaseURL:       srv.URL,
		Now:           func() time.Time { return now },
		Attestor: &EntryAttestorConfig{
			Signer:          attPriv,
			DID:             "did:web:auditor.example",
			KeyID:           "did:web:auditor.example#k1",
			TrustSchemaID:   "urn:example:schema:v1",
			AttestationType: "urn:example:att:verified",
			AttestationURI:  func(d string) string { return "https://auditor.example/" + d },
			Description:     "Verified by test auditor",
			TTL:             time.Hour,
		},
	})
	res, err := c.CrawlDomain(ctx, "127.0.0.1", "")
	if err != nil {
		t.Fatalf("CrawlDomain: %v", err)
	}
	if len(res.Entries) != 1 || len(res.Entries[0].Entry.TrustManifests) != 1 {
		t.Fatalf("expected 1 entry with 1 attestation manifest, got %+v", res.Entries)
	}
	tm := res.Entries[0].Entry.TrustManifests[0]
	if err := VerifyTrustManifest(tm, &attPriv.PublicKey, now); err != nil {
		t.Fatalf("attached attestation failed VerifyTrustManifest: %v", err)
	}

	// parseARDDNSTXT edge cases.
	if got := parseARDDNSTXT(`v=ARD1; url="/dns/ard.json"`); got != "/dns/ard.json" {
		t.Fatalf("parseARDDNSTXT quoted = %q", got)
	}
	if got := parseARDDNSTXT("v=ard1; other=1"); got != "" {
		t.Fatalf("parseARDDNSTXT missing url = %q, want empty", got)
	}
	if got := parseARDDNSTXT("v=spf1 include:_spf.google.com"); got != "" {
		t.Fatalf("parseARDDNSTXT non-ard = %q, want empty", got)
	}

	// resolveRelativeURL edge cases.
	if got := resolveRelativeURL("https://a.example/dir/index.json", "https://b.example/abs.json"); got != "https://b.example/abs.json" {
		t.Fatalf("resolveRelativeURL absolute = %q", got)
	}
	if got := resolveRelativeURL("https://a.example/dir/index.json", "/root.json"); got != "https://a.example/root.json" {
		t.Fatalf("resolveRelativeURL root-rel = %q", got)
	}
	if got := resolveRelativeURL("://bad", "rel.json"); got != "rel.json" {
		t.Fatalf("resolveRelativeURL invalid base = %q", got)
	}

	// pickPreferredDuplicate keeps highest score and merges unique TrustManifests.
	tm1 := TrustManifest{Contributor: "did:web:a.example", Signature: &TrustSignature{JWS: "s1"}}
	tm2 := TrustManifest{Contributor: "did:web:b.example", Signature: &TrustSignature{JWS: "s2"}}
	best := pickPreferredDuplicate([]SearchResultItem{
		{Entry: Entry{Identifier: "urn:air:a.example:x", TrustManifests: []TrustManifest{tm1}}, Score: 50, Source: "local"},
		{Entry: Entry{Identifier: "urn:air:a.example:x", TrustManifests: []TrustManifest{tm1, tm2}}, Score: 85, Source: "peer"},
	})
	if best.Score != 85 || best.Source != "peer" || len(best.Entry.TrustManifests) != 2 {
		t.Fatalf("unexpected pickPreferredDuplicate result: %+v", best)
	}
}
