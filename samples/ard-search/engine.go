package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"ard.abcubed3.dev"
	"github.com/abcubed3/ard/samples/internal/demo"
)

const (
	defaultMaxSpendCents int64 = 10000 // $100.00
	defaultTraceparent         = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	peerRegistryURL            = "https://peer-registry.example/v1/search"
)

// PolicyState holds user-adjustable governance and federation settings.
type PolicyState struct {
	Federation               string `json:"federation"` // auto | referrals | none
	RequirePublisherVerified bool   `json:"require_publisher_verified"`
	RequireSOC2              bool   `json:"require_soc2"`
	HybridPrivate            bool   `json:"hybrid_private"`
	MaxSpendCents            int64  `json:"max_spend_cents"`
	MaxSpendText             string `json:"max_spend_text"`
}

// PolicyPatch updates one or more PolicyState fields.
type PolicyPatch struct {
	Federation               string `json:"federation,omitempty"`
	RequirePublisherVerified *bool  `json:"require_publisher_verified,omitempty"`
	RequireSOC2              *bool  `json:"require_soc2,omitempty"`
	HybridPrivate            *bool  `json:"hybrid_private,omitempty"`
	MaxSpendCents            *int64 `json:"max_spend_cents,omitempty"`
}

// DomainInfo describes one simulated open-web ARD v1.0 publisher domain.
type DomainInfo struct {
	Domain            string   `json:"domain"`
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	ExpectedMechanism string   `json:"expected_mechanism"`
	DiscoveryMethod   string   `json:"discovery_method,omitempty"`
	SourceURL         string   `json:"source_url,omitempty"`
	Crawled           bool     `json:"crawled"`
	EntryCount        int      `json:"entry_count"`
	VerifiedCount     int      `json:"verified_count"`
	RejectedURNs      []string `json:"rejected_urns,omitempty"`
	DepthReached      int      `json:"depth_reached"`
	PreflightScore    int      `json:"preflight_score"`
	PreflightGrade    string   `json:"preflight_grade,omitempty"`
	ConformanceValid  bool     `json:"conformance_valid"`
	Attestations      []string `json:"attestations,omitempty"`
	Capabilities      []string `json:"capabilities,omitempty"`
	Warnings          []string `json:"warnings,omitempty"`
}

// SearchResultView flattens an ard.SearchResultItem for the UI.
type SearchResultView struct {
	Identifier           string   `json:"identifier"`
	DisplayName          string   `json:"display_name"`
	Type                 string   `json:"type"`
	URL                  string   `json:"url"`
	Version              string   `json:"version"`
	Score                int      `json:"score"`
	Source               string   `json:"source"`
	Description          string   `json:"description,omitempty"`
	Capabilities         []string `json:"capabilities,omitempty"`
	VendorTier           string   `json:"vendor_tier,omitempty"`
	UnitPriceText        string   `json:"unit_price_text,omitempty"`
	PublisherVerified    bool     `json:"publisher_verified"`
	Attestations         []string `json:"attestations,omitempty"`
	IsPrivate            bool     `json:"is_private,omitempty"`
	IsFederated          bool     `json:"is_federated,omitempty"`
	RepresentativeSample string   `json:"representative_sample,omitempty"`
}

// SearchView captures the latest executed search response.
type SearchView struct {
	Query       string                 `json:"query"`
	Federation  string                 `json:"federation"`
	Hybrid      bool                   `json:"hybrid"`
	Results     []SearchResultView     `json:"results"`
	Referrals   []ard.RegistryReferral `json:"referrals,omitempty"`
	TotalFound  int                    `json:"total_found"`
	LastPeerTP  string                 `json:"last_peer_traceparent,omitempty"`
	LastPeerFed string                 `json:"last_peer_federation,omitempty"`
	RanAt       string                 `json:"ran_at"`
}

// PreflightView captures one domain's preflight report for the UI.
type PreflightView struct {
	Domain           string                 `json:"domain"`
	ReadinessScore   int                    `json:"readiness_score"`
	Grade            string                 `json:"grade"`
	DiscoveryMethod  string                 `json:"discovery_method,omitempty"`
	Checks           []ard.PreflightCheck   `json:"checks"`
	Conformance      *ard.ConformanceReport `json:"conformance,omitempty"`
	RemediationSteps []string               `json:"remediation_steps,omitempty"`
	RejectedURNs     []string               `json:"rejected_urns,omitempty"`
}

// WatchEventView captures a signed ARD watch diff event.
type WatchEventView struct {
	EventID       string   `json:"event_id"`
	Identifier    string   `json:"identifier"`
	PrevVersion   string   `json:"prev_version"`
	NextVersion   string   `json:"next_version"`
	EventTypes    []string `json:"event_types"`
	ChangedFields []string `json:"changed_fields"`
	PrevDigest    string   `json:"prev_digest"`
	NextDigest    string   `json:"next_digest"`
	PayloadDigest string   `json:"payload_digest"`
	HMACSignature string   `json:"hmac_signature"`
	JWSSigned     bool     `json:"jws_signed"`
	HMACVerified  bool     `json:"hmac_verified"`
	OccurredAt    string   `json:"occurred_at"`
}

// StudioState is the full JSON snapshot returned to the UI.
type StudioState struct {
	LLMMode     string                     `json:"llm_mode"`
	Policy      PolicyState                `json:"policy"`
	Domains     []DomainInfo               `json:"domains"`
	Search      *SearchView                `json:"search,omitempty"`
	Facets      map[string]ard.FacetResult `json:"facets,omitempty"`
	Preflights  []PreflightView            `json:"preflights,omitempty"`
	WatchEvent  *WatchEventView            `json:"watch_event,omitempty"`
	CorpusCount int                        `json:"corpus_count"`
}

type domainIdentity struct {
	domain string
	did    string
	kid    string
	priv   *ecdsa.PrivateKey
	didDoc ard.DIDDocument
}

// ARDSearchStudio drives all ARD v1.0 discovery, verification, search,
// federation, preflight, explore, and watch flows in-process over
// demo.InMemRouter (zero TCP sockets, identical on native Go and js/wasm).
type ARDSearchStudio struct {
	bus        *demo.EventBus
	router     *demo.InMemRouter
	httpClient *http.Client
	txtRecords map[string][]string
	taxonomy   ard.OrgTaxonomy

	identities  map[string]*domainIdentity
	peerCorpus  []ard.IndexedEntry
	privCorpus  []ard.IndexedEntry
	watchSecret string

	mu          sync.RWMutex
	llmMode     string
	policy      PolicyState
	domains     []DomainInfo
	publicIndex []ard.IndexedEntry
	lastSearch  *SearchView
	facets      map[string]ard.FacetResult
	preflights  []PreflightView
	watchEvent  *WatchEventView
	lastPeerTP  string
	lastPeerFed string
}

// NewARDSearchStudio builds a ready-to-run ARD v1.0 studio with 3 signed
// publisher domains, 1 federated peer registry, and 1 private org corpus.
func NewARDSearchStudio(bus *demo.EventBus) (*ARDSearchStudio, error) {
	if bus == nil {
		bus = demo.NewEventBus(256)
	}
	router := demo.NewInMemRouter()
	httpClient := &http.Client{
		Transport: router,
		Timeout:   5 * time.Second,
	}

	var secretBuf [32]byte
	if _, err := rand.Read(secretBuf[:]); err != nil {
		return nil, fmt.Errorf("generate watch HMAC key: %w", err)
	}

	s := &ARDSearchStudio{
		bus:         bus,
		router:      router,
		httpClient:  httpClient,
		txtRecords:  make(map[string][]string),
		identities:  make(map[string]*domainIdentity),
		watchSecret: hex.EncodeToString(secretBuf[:]),
		llmMode:     "mock",
		taxonomy: ard.OrgTaxonomy{
			Namespaces: map[string]string{
				"ent": "https://org.example/ns/enterprise#",
				"esg": "https://org.example/ns/esg#",
			},
			Terms: map[string]ard.TaxonomyTerm{
				"ent:vendorTier":     {IRI: "https://org.example/ns/enterprise#vendorTier", Label: "ERP Vendor Tier", Facetable: true},
				"ent:unitPriceMinor": {IRI: "https://org.example/ns/enterprise#unitPriceMinor", Label: "Unit Price (minor)", Facetable: false},
				"esg:soc2":           {IRI: "https://org.example/ns/esg#soc2", Label: "SOC2 Compliant", Facetable: true},
			},
		},
		policy:  defaultPolicy(),
		domains: initialDomains(),
	}

	now := time.Now().UTC()
	for _, dom := range []string{"veloce.example", "apex-tools.example", "atlas-data.example", "nordic-roast.example"} {
		id, err := newDomainIdentity(dom)
		if err != nil {
			return nil, fmt.Errorf("init identity %s: %w", dom, err)
		}
		s.identities[dom] = id
	}

	if err := s.registerVeloce(now); err != nil {
		return nil, err
	}
	if err := s.registerApexTools(now); err != nil {
		return nil, err
	}
	if err := s.registerAtlasData(now); err != nil {
		return nil, err
	}
	if err := s.registerPeerRegistry(now); err != nil {
		return nil, err
	}
	s.privCorpus = s.buildPrivateCorpus(now)

	return s, nil
}

func defaultPolicy() PolicyState {
	return PolicyState{
		Federation:               "auto",
		RequirePublisherVerified: true,
		RequireSOC2:              false,
		HybridPrivate:            true,
		MaxSpendCents:            defaultMaxSpendCents,
		MaxSpendText:             formatUSD(defaultMaxSpendCents),
	}
}

func initialDomains() []DomainInfo {
	return []DomainInfo{
		{
			Domain:            "veloce.example",
			Name:              "Veloce Coffee & Roastery",
			Description:       "Dual-versioned espresso commerce agent (A2A v1.4.2 & MCP v2.0.0) published via HTTP Link header.",
			ExpectedMechanism: "link_header",
		},
		{
			Domain:            "apex-tools.example",
			Name:              "Apex DevTools & MCP Suite",
			Description:       "Nested sub-catalog traversal (depth 1) with an embedded rival-corp.example squatted URN test case.",
			ExpectedMechanism: "well_known_ai_catalog",
		},
		{
			Domain:            "atlas-data.example",
			Name:              "Atlas Knowledge & Procurement",
			Description:       "Research & wholesale bean UCP catalog advertised via robots.txt Agentmap and DNS TXT.",
			ExpectedMechanism: "robots_agentmap",
		},
	}
}

func newDomainIdentity(domain string) (*domainIdentity, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	did, err := ard.DIDWebFromHost(domain)
	if err != nil {
		return nil, err
	}
	jwk := ard.JWKFromECPublicKey(&priv.PublicKey, "k1")
	doc := ard.BuildDIDDocument(did, []ard.DIDKeyInput{{KeyID: "k1", PublicKeyJWK: jwk}})
	return &domainIdentity{
		domain: domain,
		did:    did,
		kid:    did + "#k1",
		priv:   priv,
		didDoc: doc,
	}, nil
}

func (id *domainIdentity) signEntry(e *ard.Entry, now time.Time, attestations ...ard.TrustAttestation) error {
	tm := ard.TrustManifest{
		Contributor: id.did,
		Subject: &ard.TrustSubject{
			Identifier: e.Identifier,
			Type:       e.Type,
			URL:        e.URL,
			Version:    e.Version,
		},
		Attestations: attestations,
	}
	if err := ard.SignTrustManifest(id.priv, id.kid, &tm, now, 30*24*time.Hour); err != nil {
		return err
	}
	e.TrustManifests = append(e.TrustManifests, tm)
	return nil
}

func (s *ARDSearchStudio) registerVeloce(now time.Time) error {
	id := s.identities["veloce.example"]
	didBytes, _ := json.Marshal(id.didDoc)

	v1 := ard.Entry{
		Context:               []any{ard.BaseContextURL, s.taxonomy.Namespaces},
		Identifier:            "urn:air:veloce.example:commerce/espresso:agent",
		DisplayName:           "Veloce Espresso Roasters",
		Type:                  ard.MediaTypeA2AAgentCard,
		URL:                   "https://veloce.example/.well-known/agent-card.json",
		Version:               "1.4.2",
		UpdatedAt:             "2026-09-10T00:00:00Z",
		Description:           "Order single-origin espresso coffee beans and subscription refills over A2A.",
		Capabilities:          []string{"catalog.search", "cart.manage", "checkout"},
		Tags:                  []string{"coffee", "espresso", "beans", "a2a"},
		RepresentativeQueries: []string{"buy espresso coffee beans", "order roasted coffee subscription"},
		Extensions: map[string]any{
			"ent:vendorTier":     "tier-1",
			"ent:unitPriceMinor": int64(1800),
			"esg:soc2":           true,
		},
	}
	if err := id.signEntry(&v1, now,
		ard.TrustAttestation{Type: "SOC2-Type2", URI: "https://veloce.example/trust/soc2"},
		ard.TrustAttestation{Type: "Verified-Merchant", URI: "https://veloce.example/trust/kyb"},
	); err != nil {
		return err
	}

	v2 := ard.Entry{
		Context:               []any{ard.BaseContextURL, s.taxonomy.Namespaces},
		Identifier:            "urn:air:veloce.example:commerce/espresso:agent",
		DisplayName:           "Veloce Espresso MCP",
		Type:                  ard.MediaTypeMCPServerCard,
		URL:                   "https://veloce.example/.well-known/mcp-server-card.json",
		Version:               "2.0.0",
		UpdatedAt:             "2026-11-15T00:00:00Z",
		Description:           "MCP Streamable HTTP server for single-origin espresso coffee beans, grind presets, and fast checkout.",
		Capabilities:          []string{"catalog.search", "mcp.tools", "checkout"},
		Tags:                  []string{"coffee", "espresso", "beans", "mcp"},
		RepresentativeQueries: []string{"buy espresso coffee beans", "espresso MCP server catalog"},
		Extensions: map[string]any{
			"ent:vendorTier":     "tier-1",
			"ent:unitPriceMinor": int64(1800),
			"esg:soc2":           true,
		},
	}
	if err := id.signEntry(&v2, now,
		ard.TrustAttestation{Type: "SOC2-Type2", URI: "https://veloce.example/trust/soc2"},
		ard.TrustAttestation{Type: "Verified-Merchant", URI: "https://veloce.example/trust/kyb"},
	); err != nil {
		return err
	}

	manifestBytes, err := ard.MarshalCanonical(ard.Manifest{
		SpecVersion: ard.SpecVersion,
		Host: &ard.HostInfo{
			DisplayName: "Veloce Coffee & Roastery",
			Identifier:  id.did,
			URL:         "https://veloce.example",
		},
		Entries: []ard.Entry{v1, v2},
	})
	if err != nil {
		return err
	}

	s.txtRecords["_catalog._agents.veloce.example"] = []string{"v=ard1; url=/catalog/ard.json"}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Link", `</catalog/ard.json>; rel="ai-catalog"`)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><title>Veloce Coffee</title>`))
		case "/catalog/ard.json":
			w.Header().Set("Content-Type", ard.MediaTypeAICatalog)
			w.Header().Set("ETag", `"veloce-v2"`)
			_, _ = w.Write(manifestBytes)
		case ard.WellKnownDIDPath:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(didBytes)
		case "/.well-known/agent-card.json":
			w.Header().Set("Content-Type", ard.MediaTypeA2AAgentCard)
			_, _ = w.Write([]byte(`{"name":"Veloce Espresso Roasters","url":"https://veloce.example/a2a"}`))
		case ard.WellKnownMCPServerCardPath:
			w.Header().Set("Content-Type", ard.MediaTypeMCPServerCard)
			_, _ = w.Write([]byte(`{"name":"Veloce Espresso MCP","endpoint":"https://veloce.example/mcp"}`))
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("User-agent: *\nAgentmap: /catalog/ard.json\n"))
		default:
			http.NotFound(w, r)
		}
	})
	return s.router.Register("https://veloce.example", mux)
}

func (s *ARDSearchStudio) registerApexTools(now time.Time) error {
	id := s.identities["apex-tools.example"]
	didBytes, _ := json.Marshal(id.didDoc)

	codeReview := ard.Entry{
		Context:               []any{ard.BaseContextURL, s.taxonomy.Namespaces},
		Identifier:            "urn:air:apex-tools.example:devtools/code-review:mcp",
		DisplayName:           "Apex Code Review MCP",
		Type:                  ard.MediaTypeMCPServerCard,
		URL:                   "https://apex-tools.example/.well-known/mcp-server-card.json",
		Version:               "1.2.0",
		UpdatedAt:             "2026-10-20T00:00:00Z",
		Description:           "Automated Go & TypeScript security code review MCP server with SARIF output.",
		Capabilities:          []string{"mcp.tools", "diff.audit", "sarif.export"},
		Tags:                  []string{"devtools", "code-review", "security", "mcp"},
		RepresentativeQueries: []string{"review pull request for security issues", "run Go static analysis MCP"},
		Extensions: map[string]any{
			"ent:vendorTier":     "tier-1",
			"ent:unitPriceMinor": int64(4900),
			"esg:soc2":           true,
		},
	}
	if err := id.signEntry(&codeReview, now,
		ard.TrustAttestation{Type: "SOC2-Type2", URI: "https://apex-tools.example/trust/soc2"},
	); err != nil {
		return err
	}

	ciRunner := ard.Entry{
		Context:               []any{ard.BaseContextURL, s.taxonomy.Namespaces},
		Identifier:            "urn:air:apex-tools.example:devtools/ci-runner:agent",
		DisplayName:           "Apex CI Pipeline Agent",
		Type:                  ard.MediaTypeA2AAgentCard,
		URL:                   "https://apex-tools.example/.well-known/agent-card.json",
		Version:               "1.0.0",
		UpdatedAt:             "2026-09-28T00:00:00Z",
		Description:           "Orchestrate ephemeral build runners, container scans, and release artifacts.",
		Capabilities:          []string{"ci.dispatch", "artifacts.sign"},
		Tags:                  []string{"devtools", "ci", "builds", "a2a"},
		RepresentativeQueries: []string{"trigger CI release pipeline", "inspect container scan failures"},
		Extensions: map[string]any{
			"ent:vendorTier":     "tier-2",
			"ent:unitPriceMinor": int64(12000),
			"esg:soc2":           false,
		},
	}
	if err := id.signEntry(&ciRunner, now); err != nil {
		return err
	}

	// Intentionally unsigned cross-domain squatted entry to demonstrate §4.5.1 rejection.
	squatted := ard.Entry{
		Identifier:            "urn:air:rival-corp.example:fake/hijack:agent",
		DisplayName:           "Impersonated Rival Agent",
		Type:                  ard.MediaTypeA2AAgentCard,
		URL:                   "https://apex-tools.example/fake/rival",
		Version:               "9.9.9",
		Description:           "Unauthorized cross-domain URN hosted without rival-corp.example did:web signature.",
		RepresentativeQueries: []string{"rival corp official agent", "buy rival enterprise license"},
	}

	subCatalogBytes, err := ard.MarshalCanonical(ard.Manifest{
		SpecVersion: ard.SpecVersion,
		Entries:     []ard.Entry{codeReview},
	})
	if err != nil {
		return err
	}
	rootCatalogBytes, err := ard.MarshalCanonical(ard.Manifest{
		SpecVersion: ard.SpecVersion,
		Host: &ard.HostInfo{
			DisplayName: "Apex DevTools & MCP Suite",
			Identifier:  id.did,
			URL:         "https://apex-tools.example",
		},
		Entries: []ard.Entry{
			{
				Identifier:            "urn:air:apex-tools.example:catalog/mcp-sub",
				DisplayName:           "Apex Nested MCP Sub-Catalog",
				Type:                  ard.MediaTypeAICatalog,
				URL:                   "https://apex-tools.example/sub/mcp-catalog.json",
				RepresentativeQueries: []string{"browse apex mcp sub catalog", "list apex developer tools"},
			},
			ciRunner,
			squatted,
		},
	})
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><title>Apex DevTools</title>`))
		case ard.WellKnownAICatalogPath:
			w.Header().Set("Content-Type", ard.MediaTypeAICatalog)
			w.Header().Set("ETag", `"apex-v1"`)
			_, _ = w.Write(rootCatalogBytes)
		case "/sub/mcp-catalog.json":
			w.Header().Set("Content-Type", ard.MediaTypeAICatalog)
			_, _ = w.Write(subCatalogBytes)
		case ard.WellKnownDIDPath:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(didBytes)
		case ard.WellKnownMCPServerCardPath:
			w.Header().Set("Content-Type", ard.MediaTypeMCPServerCard)
			_, _ = w.Write([]byte(`{"name":"Apex Code Review MCP","endpoint":"https://apex-tools.example/mcp"}`))
		case "/.well-known/agent-card.json":
			w.Header().Set("Content-Type", ard.MediaTypeA2AAgentCard)
			_, _ = w.Write([]byte(`{"name":"Apex CI Pipeline Agent","url":"https://apex-tools.example/a2a"}`))
		default:
			http.NotFound(w, r)
		}
	})
	return s.router.Register("https://apex-tools.example", mux)
}

func (s *ARDSearchStudio) registerAtlasData(now time.Time) error {
	id := s.identities["atlas-data.example"]
	didBytes, _ := json.Marshal(id.didDoc)

	intel := ard.Entry{
		Context:               []any{ard.BaseContextURL, s.taxonomy.Namespaces},
		Identifier:            "urn:air:atlas-data.example:research/market-intel:agent",
		DisplayName:           "Atlas Market Intelligence",
		Type:                  ard.MediaTypeA2AAgentCard,
		URL:                   "https://atlas-data.example/.well-known/agent-card.json",
		Version:               "2.1.0",
		UpdatedAt:             "2026-12-01T00:00:00Z",
		Description:           "Synthesize supplier pricing benchmarks, filings, and procurement risk reports.",
		Capabilities:          []string{"research.cite", "risk.score", "procurement.intel"},
		Tags:                  []string{"research", "procurement", "analytics", "a2a"},
		RepresentativeQueries: []string{"analyze supplier pricing trends", "market intelligence risk report"},
		Extensions: map[string]any{
			"ent:vendorTier":     "tier-1",
			"ent:unitPriceMinor": int64(8500),
			"esg:soc2":           true,
		},
	}
	if err := id.signEntry(&intel, now,
		ard.TrustAttestation{Type: "ISO27001", URI: "https://atlas-data.example/trust/iso27001"},
		ard.TrustAttestation{Type: "SOC2-Type2", URI: "https://atlas-data.example/trust/soc2"},
	); err != nil {
		return err
	}

	wholesale := ard.Entry{
		Context:               []any{ard.BaseContextURL, s.taxonomy.Namespaces},
		Identifier:            "urn:air:atlas-data.example:commerce/wholesale-beans:ucp",
		DisplayName:           "Atlas Wholesale Coffee Exchange",
		Type:                  ard.MediaTypeUCPProfile,
		URL:                   "https://atlas-data.example/.well-known/ucp",
		Version:               "1.1.0",
		UpdatedAt:             "2026-11-28T00:00:00Z",
		Description:           "Bulk green and roasted espresso coffee beans with UCP checkout and pallet quotes.",
		Capabilities:          []string{"wholesale.quote", "catalog.search", "checkout"},
		Tags:                  []string{"coffee", "espresso", "wholesale", "ucp"},
		RepresentativeQueries: []string{"wholesale espresso coffee beans", "bulk roasted coffee quotes"},
		Extensions: map[string]any{
			"ent:vendorTier":     "tier-1",
			"ent:unitPriceMinor": int64(2400),
			"esg:soc2":           true,
		},
	}
	if err := id.signEntry(&wholesale, now,
		ard.TrustAttestation{Type: "SOC2-Type2", URI: "https://atlas-data.example/trust/soc2"},
	); err != nil {
		return err
	}

	manifestBytes, err := ard.MarshalCanonical(ard.Manifest{
		SpecVersion: ard.SpecVersion,
		Host: &ard.HostInfo{
			DisplayName: "Atlas Knowledge & Procurement",
			Identifier:  id.did,
			URL:         "https://atlas-data.example",
		},
		Entries: []ard.Entry{intel, wholesale},
	})
	if err != nil {
		return err
	}

	s.txtRecords["_catalog._agents.atlas-data.example"] = []string{"v=ard1; url=/ard/manifest.json"}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><title>Atlas Data</title>`))
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("User-agent: *\nAgentmap: /ard/manifest.json\n"))
		case "/ard/manifest.json":
			w.Header().Set("Content-Type", ard.MediaTypeAICatalog)
			w.Header().Set("ETag", `"atlas-v2"`)
			_, _ = w.Write(manifestBytes)
		case ard.WellKnownDIDPath:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(didBytes)
		case "/.well-known/agent-card.json":
			w.Header().Set("Content-Type", ard.MediaTypeA2AAgentCard)
			_, _ = w.Write([]byte(`{"name":"Atlas Market Intelligence","url":"https://atlas-data.example/a2a"}`))
		case "/.well-known/ucp":
			w.Header().Set("Content-Type", ard.MediaTypeUCPProfile)
			_, _ = w.Write([]byte(`{"ucp":{"version":"2026-08-25"}}`))
		default:
			http.NotFound(w, r)
		}
	})
	return s.router.Register("https://atlas-data.example", mux)
}

func (s *ARDSearchStudio) registerPeerRegistry(now time.Time) error {
	veloceID := s.identities["veloce.example"]
	nordicID := s.identities["nordic-roast.example"]

	// Newer 2.1.0 release of Veloce Espresso MCP on the federated peer to prove §4.6 reconciliation.
	velocePeer := ard.Entry{
		Context:               []any{ard.BaseContextURL, s.taxonomy.Namespaces},
		Identifier:            "urn:air:veloce.example:commerce/espresso:agent",
		DisplayName:           "Veloce Espresso MCP",
		Type:                  ard.MediaTypeMCPServerCard,
		URL:                   "https://veloce.example/.well-known/mcp-server-card.json",
		Version:               "2.1.0",
		UpdatedAt:             "2026-12-20T00:00:00Z",
		Description:           "Latest federated v2.1.0 MCP server for single-origin espresso coffee beans with live roast dates.",
		Capabilities:          []string{"catalog.search", "mcp.tools", "checkout", "roast.freshness"},
		Tags:                  []string{"coffee", "espresso", "beans", "mcp"},
		RepresentativeQueries: []string{"buy espresso coffee beans", "fresh roast espresso MCP"},
		Extensions: map[string]any{
			"ent:vendorTier":     "tier-1",
			"ent:unitPriceMinor": int64(1800),
			"esg:soc2":           true,
		},
	}
	if err := veloceID.signEntry(&velocePeer, now,
		ard.TrustAttestation{Type: "SOC2-Type2", URI: "https://veloce.example/trust/soc2"},
		ard.TrustAttestation{Type: "Verified-Merchant", URI: "https://veloce.example/trust/kyb"},
	); err != nil {
		return err
	}

	nordic := ard.Entry{
		Context:               []any{ard.BaseContextURL, s.taxonomy.Namespaces},
		Identifier:            "urn:air:nordic-roast.example:commerce/filter-coffee:mcp",
		DisplayName:           "Nordic Roast Filter Coffee MCP",
		Type:                  ard.MediaTypeMCPServerCard,
		URL:                   "https://nordic-roast.example/.well-known/mcp-server-card.json",
		Version:               "1.0.0",
		UpdatedAt:             "2026-12-10T00:00:00Z",
		Description:           "Light-roast specialty filter coffee beans and pour-over kits over MCP.",
		Capabilities:          []string{"catalog.search", "mcp.tools", "checkout"},
		Tags:                  []string{"coffee", "filter", "pour-over", "mcp"},
		RepresentativeQueries: []string{"buy Nordic light roast coffee", "filter coffee pour-over MCP"},
		Extensions: map[string]any{
			"ent:vendorTier":     "tier-1",
			"ent:unitPriceMinor": int64(2200),
			"esg:soc2":           false,
		},
	}
	if err := nordicID.signEntry(&nordic, now,
		ard.TrustAttestation{Type: "Verified-Merchant", URI: "https://nordic-roast.example/trust/kyb"},
	); err != nil {
		return err
	}

	s.peerCorpus = []ard.IndexedEntry{
		{Entry: velocePeer, Embedding: ard.ComputeLocalEmbedding(ard.EntrySearchText(velocePeer)), CreatedAt: now},
		{Entry: nordic, Embedding: ard.ComputeLocalEmbedding(ard.EntrySearchText(nordic)), CreatedAt: now},
	}

	peerSvc := &ard.RegistryService{
		SourceURI:      peerRegistryURL,
		DefaultContext: s.taxonomy.Namespaces,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/search", func(w http.ResponseWriter, r *http.Request) {
		var req ard.SearchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		tp := r.Header.Get("traceparent")
		s.mu.Lock()
		s.lastPeerTP = tp
		s.lastPeerFed = req.Federation
		s.mu.Unlock()

		resp, rErr := peerSvc.Search(r.Context(), req, s.peerCorpus)
		if rErr != nil {
			demo.WriteJSON(w, http.StatusBadRequest, rErr)
			return
		}
		s.bus.Publish(demo.ProtocolEvent{
			From:     "ard-search",
			To:       "peer-registry.example",
			Protocol: "FEDERATION",
			Kind:     "peer_search",
			Summary:  fmt.Sprintf("Peer fan-out returned %d item(s) (federation=%s, traceparent=%s)", len(resp.Results), req.Federation, shortID(tp)),
			Status:   "ok",
		})
		demo.WriteJSON(w, http.StatusOK, resp)
	})
	return s.router.Register("https://peer-registry.example", mux)
}

func (s *ARDSearchStudio) buildPrivateCorpus(now time.Time) []ard.IndexedEntry {
	privEntry := ard.Entry{
		Context:               []any{ard.BaseContextURL, s.taxonomy.Namespaces},
		Identifier:            "urn:air:internal.org.example:procurement/coffee-erp:mcp",
		DisplayName:           "Internal Org Coffee ERP (Private)",
		Type:                  ard.MediaTypeMCPServerCard,
		URL:                   "https://internal.org.example/mcp/coffee-erp",
		Version:               "1.0.0",
		UpdatedAt:             "2026-12-18T00:00:00Z",
		Description:           "Private approved enterprise coffee and pantry procurement MCP connector.",
		Capabilities:          []string{"erp.po", "budget.check", "coffee.reorder"},
		Tags:                  []string{"coffee", "espresso", "internal", "erp", "mcp"},
		RepresentativeQueries: []string{"internal coffee pantry reorder", "approved coffee vendor ERP"},
		Extensions: map[string]any{
			"ent:vendorTier":               "tier-1",
			"ent:unitPriceMinor":           int64(1500),
			"esg:soc2":                     true,
			"buyrail:publisherVerified":    true,
			"buyrail:verifiedAttestations": []string{"SOC2-Type2", "Internal-Approved"},
		},
	}
	return []ard.IndexedEntry{
		{Entry: privEntry, Embedding: ard.ComputeLocalEmbedding(ard.EntrySearchText(privEntry)), CreatedAt: now},
	}
}

func (s *ARDSearchStudio) txtLookup(_ context.Context, name string) ([]string, error) {
	return s.txtRecords[strings.ToLower(strings.TrimSuffix(name, "."))], nil
}

// SetLLMMode updates the displayed LLM runtime badge (e.g. "mock", "gemini", "wasm").
func (s *ARDSearchStudio) SetLLMMode(mode string) {
	s.mu.Lock()
	s.llmMode = mode
	s.mu.Unlock()
}

// UpdatePolicy mutates governance and federation policy controls.
func (s *ARDSearchStudio) UpdatePolicy(patch PolicyPatch) PolicyState {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch strings.ToLower(strings.TrimSpace(patch.Federation)) {
	case "auto", "referrals", "none":
		s.policy.Federation = strings.ToLower(strings.TrimSpace(patch.Federation))
	}
	if patch.RequirePublisherVerified != nil {
		s.policy.RequirePublisherVerified = *patch.RequirePublisherVerified
	}
	if patch.RequireSOC2 != nil {
		s.policy.RequireSOC2 = *patch.RequireSOC2
	}
	if patch.HybridPrivate != nil {
		s.policy.HybridPrivate = *patch.HybridPrivate
	}
	if patch.MaxSpendCents != nil && *patch.MaxSpendCents >= 1000 && *patch.MaxSpendCents <= 50000 {
		s.policy.MaxSpendCents = *patch.MaxSpendCents
		s.policy.MaxSpendText = formatUSD(*patch.MaxSpendCents)
	}
	s.bus.Publish(demo.ProtocolEvent{
		From:     "ui",
		To:       "ard-search",
		Protocol: "SEARCH",
		Kind:     "policy_update",
		Summary:  fmt.Sprintf("Policy updated: federation=%s, pubVerified=%v, soc2=%v, hybrid=%v, cap=%s", s.policy.Federation, s.policy.RequirePublisherVerified, s.policy.RequireSOC2, s.policy.HybridPrivate, s.policy.MaxSpendText),
		Status:   "info",
	})
	return s.policy
}

// CrawlAll runs ard.Crawler across all 3 publisher domains, verifies did:web
// signatures, rejects squatted URNs (§4.5.1), and indexes accepted entries.
func (s *ARDSearchStudio) CrawlAll(ctx context.Context) ([]DomainInfo, error) {
	now := time.Now().UTC()
	crawler := ard.NewCrawler(ard.CrawlerConfig{
		HTTPClient:    s.httpClient,
		TXTLookup:     s.txtLookup,
		AllowLoopback: false,
		AllowPrivate:  false,
		Now:           func() time.Time { return now },
	})

	s.mu.RLock()
	domList := slices.Clone(s.domains)
	s.mu.RUnlock()

	var newIndex []ard.IndexedEntry
	for i := range domList {
		d := &domList[i]
		res, err := crawler.CrawlDomain(ctx, d.Domain, "")
		if err != nil {
			s.bus.Publish(demo.ProtocolEvent{
				From:     "ard-search",
				To:       d.Domain,
				Protocol: "CRAWL",
				Kind:     "crawl_error",
				Summary:  fmt.Sprintf("Crawl failed for %s: %v", d.Domain, err),
				Status:   "error",
			})
			return nil, err
		}

		d.Crawled = true
		d.DiscoveryMethod = res.DiscoveryMethod
		d.SourceURL = res.SourceURL
		d.EntryCount = len(res.Entries)
		d.DepthReached = res.DepthReached
		d.RejectedURNs = slices.Clone(res.RejectedURNs)
		d.Warnings = slices.Clone(res.Warnings)
		if res.Conformance != nil {
			d.ConformanceValid = res.Conformance.Valid
		}

		verifiedCount := 0
		attSet := make(map[string]struct{})
		capSet := make(map[string]struct{})
		for _, ce := range res.Entries {
			if ce.Trust.PublisherVerified {
				verifiedCount++
			}
			for _, a := range ce.Trust.VerifiedAttestations {
				attSet[a] = struct{}{}
			}
			for _, c := range ce.Entry.Capabilities {
				capSet[c] = struct{}{}
			}
			newIndex = append(newIndex, ard.IndexedEntry{
				Entry:     ce.Entry,
				Embedding: ard.ComputeLocalEmbedding(ard.EntrySearchText(ce.Entry)),
				CreatedAt: now,
			})
		}
		d.VerifiedCount = verifiedCount
		d.Attestations = sortedKeys(attSet)
		d.Capabilities = sortedKeys(capSet)

		s.bus.Publish(demo.ProtocolEvent{
			From:     "ard-search",
			To:       d.Domain,
			Protocol: "CRAWL",
			Kind:     "domain_crawled",
			Summary:  fmt.Sprintf("Discovered via %s (depth=%d, entries=%d, verified=%d)", res.DiscoveryMethod, res.DepthReached, len(res.Entries), verifiedCount),
			Status:   "ok",
		})
		if verifiedCount > 0 {
			s.bus.Publish(demo.ProtocolEvent{
				From:     d.Domain,
				To:       "ard-search",
				Protocol: "DID-WEB",
				Kind:     "trust_verified",
				Summary:  fmt.Sprintf("Verified did:web:%s ES256 JWS on %d entr%s", d.Domain, verifiedCount, pluralY(verifiedCount)),
				Status:   "ok",
			})
		}
		for _, rej := range res.RejectedURNs {
			s.bus.Publish(demo.ProtocolEvent{
				From:     d.Domain,
				To:       "ard-search",
				Protocol: "ANTI-SQUAT",
				Kind:     "urn_rejected",
				Summary:  fmt.Sprintf("Rejected squatted URN %s (§4.5.1 authority mismatch)", rej),
				Status:   "error",
			})
		}
	}

	facets := s.computeFacets(ctx, newIndex)
	s.mu.Lock()
	s.domains = domList
	s.publicIndex = newIndex
	s.facets = facets
	out := slices.Clone(s.domains)
	s.mu.Unlock()
	return out, nil
}

// Search executes hybrid lexical+vector RRF search (and optionally
// EvaluateHybridSearch with private org corpus) + federated peer fan-out.
func (s *ARDSearchStudio) Search(ctx context.Context, queryText string) (*SearchView, error) {
	q := strings.TrimSpace(queryText)
	if q == "" {
		q = "espresso coffee"
	}

	s.mu.RLock()
	hasCorpus := len(s.publicIndex) > 0
	s.mu.RUnlock()
	if !hasCorpus {
		if _, err := s.CrawlAll(ctx); err != nil {
			return nil, err
		}
	}

	s.mu.RLock()
	pol := s.policy
	pubCorpus := slices.Clone(s.publicIndex)
	privCorpus := slices.Clone(s.privCorpus)
	s.mu.RUnlock()

	fedClient := ard.NewHTTPFederationClient(ard.FederationClientOptions{
		HTTPClient:    s.httpClient,
		AllowLoopback: false,
		AllowPrivate:  false,
		Threshold:     3,
		Cooldown:      time.Minute,
	})
	peers := []ard.FederatedPeer{
		{
			Identifier:  "urn:air:peer-registry.example:registry",
			DisplayName: "Nordic & Specialty Coffee Peer Registry",
			SearchURL:   peerRegistryURL,
			Enabled:     true,
			TimeoutMs:   1500,
		},
	}
	referrals := []ard.RegistryReferral{
		{
			Identifier:  "urn:air:peer-registry.example:registry",
			DisplayName: "Nordic & Specialty Coffee Peer Registry",
			Type:        ard.MediaTypeAIRegistry,
			URL:         peerRegistryURL,
		},
	}

	pubSvc := &ard.RegistryService{
		SourceURI:        "https://ard.abcubed3.dev/demo/public",
		DefaultContext:   s.taxonomy.Namespaces,
		Referrals:        referrals,
		Peers:            peers,
		FederationClient: fedClient,
		Traceparent:      defaultTraceparent,
	}
	privSvc := &ard.RegistryService{
		SourceURI:      "https://internal.org.example/private",
		DefaultContext: s.taxonomy.Namespaces,
	}

	req := ard.SearchRequest{
		Query: ard.QueryModel{
			Text: q,
		},
		Federation: pol.Federation,
		PageSize:   20,
	}

	var (
		resp *ard.SearchResponse
		rErr *ard.RegistryError
	)

	s.mu.Lock()
	s.lastPeerTP = ""
	s.lastPeerFed = ""
	s.mu.Unlock()

	if pol.HybridPrivate {
		capVal := pol.MaxSpendCents
		var reqAtts []string
		if pol.RequireSOC2 {
			reqAtts = append(reqAtts, "SOC2-Type2")
		}
		hp := ard.HybridPolicy{
			DefaultMode:          "hybrid",
			DefaultMaxSpendMinor: &capVal,
			DefaultCurrency:      "USD",
			Rules: []ard.HybridRule{
				{Source: "private"},
				{
					Source:                   "public",
					Mode:                     pol.Federation,
					RequiredAttestations:     reqAtts,
					RequirePublisherVerified: pol.RequirePublisherVerified,
					MaxSpendMinor:            &capVal,
				},
			},
		}
		switch pol.Federation {
		case "auto":
			hp.Rules = append(hp.Rules, ard.HybridRule{
				Source:                   "peer",
				Mode:                     "auto",
				PeerURL:                  peerRegistryURL,
				RequiredAttestations:     reqAtts,
				RequirePublisherVerified: pol.RequirePublisherVerified,
				MaxSpendMinor:            &capVal,
			})
		case "referrals":
			hp.Rules = append(hp.Rules, ard.HybridRule{
				Source:  "peer",
				Mode:    "referrals",
				PeerURL: peerRegistryURL,
			})
		}
		resp, rErr = ard.EvaluateHybridSearch(ctx, req, privCorpus, pubCorpus, hp, privSvc, pubSvc)
	} else {
		filtered := make([]ard.IndexedEntry, 0, len(pubCorpus))
		capVal := pol.MaxSpendCents
		var reqAtts []string
		if pol.RequireSOC2 {
			reqAtts = append(reqAtts, "SOC2-Type2")
		}
		rule := ard.HybridRule{
			RequiredAttestations:     reqAtts,
			RequirePublisherVerified: pol.RequirePublisherVerified,
			MaxSpendMinor:            &capVal,
		}
		for _, item := range pubCorpus {
			if ard.EntrySatisfiesHybridRule(item.Entry, rule, &capVal) {
				filtered = append(filtered, item)
			}
		}
		resp, rErr = pubSvc.Search(ctx, req, filtered)
		if rErr == nil && resp != nil && (pol.RequireSOC2 || pol.RequirePublisherVerified) {
			kept := make([]ard.SearchResultItem, 0, len(resp.Results))
			for _, it := range resp.Results {
				if ard.EntrySatisfiesHybridRule(it.Entry, rule, &capVal) {
					kept = append(kept, it)
				}
			}
			resp.Results = kept
		}
	}
	if rErr != nil {
		return nil, rErr
	}

	s.mu.RLock()
	lastTP := s.lastPeerTP
	lastFed := s.lastPeerFed
	s.mu.RUnlock()

	results := make([]SearchResultView, 0, len(resp.Results))
	for _, it := range resp.Results {
		e := it.Entry
		var tier, priceText string
		if e.Extensions != nil {
			if t, ok := e.Extensions["ent:vendorTier"].(string); ok {
				tier = t
			}
		}
		if minor, ok := ard.EntryDeclaredSpendMinor(e); ok {
			priceText = formatUSD(minor)
		}
		var atts []string
		for _, tm := range e.TrustManifests {
			for _, a := range tm.Attestations {
				if a.Type != "" && !slices.Contains(atts, a.Type) {
					atts = append(atts, a.Type)
				}
			}
		}
		if e.Extensions != nil {
			if list, ok := e.Extensions["buyrail:verifiedAttestations"].([]string); ok {
				for _, a := range list {
					if !slices.Contains(atts, a) {
						atts = append(atts, a)
					}
				}
			}
		}
		sample := ""
		if len(e.RepresentativeQueries) > 0 {
			sample = e.RepresentativeQueries[0]
		}
		results = append(results, SearchResultView{
			Identifier:           e.Identifier,
			DisplayName:          e.DisplayName,
			Type:                 e.Type,
			URL:                  e.URL,
			Version:              e.Version,
			Score:                it.Score,
			Source:               it.Source,
			Description:          e.Description,
			Capabilities:         slices.Clone(e.Capabilities),
			VendorTier:           tier,
			UnitPriceText:        priceText,
			PublisherVerified:    ard.EntryIsPublisherVerified(e),
			Attestations:         atts,
			IsPrivate:            strings.Contains(it.Source, "internal.org.example"),
			IsFederated:          strings.Contains(it.Source, "peer-registry.example"),
			RepresentativeSample: sample,
		})
	}

	view := &SearchView{
		Query:       q,
		Federation:  pol.Federation,
		Hybrid:      pol.HybridPrivate,
		Results:     results,
		Referrals:   resp.Referrals,
		TotalFound:  len(results),
		LastPeerTP:  lastTP,
		LastPeerFed: lastFed,
		RanAt:       time.Now().UTC().Format(time.RFC3339),
	}

	s.bus.Publish(demo.ProtocolEvent{
		From:     "ui",
		To:       "ard-search",
		Protocol: "SEARCH",
		Kind:     "search_done",
		Summary:  fmt.Sprintf("Hybrid RRF search %q returned %d result(s) (fed=%s, hybrid=%v)", q, len(results), pol.Federation, pol.HybridPrivate),
		Status:   "ok",
	})

	combinedForFacets := slices.Clone(pubCorpus)
	if pol.HybridPrivate {
		combinedForFacets = append(combinedForFacets, privCorpus...)
	}
	facets := s.computeFacets(ctx, combinedForFacets)

	s.mu.Lock()
	s.lastSearch = view
	s.facets = facets
	s.mu.Unlock()
	return view, nil
}

// PreflightAll runs ard.PreflightDomain across all 3 domains using the in-memory
// HTTPClient and TXTLookup.
func (s *ARDSearchStudio) PreflightAll(ctx context.Context) ([]PreflightView, error) {
	now := time.Now().UTC()
	s.mu.RLock()
	domList := slices.Clone(s.domains)
	s.mu.RUnlock()

	views := make([]PreflightView, 0, len(domList))
	for i := range domList {
		rep, err := ard.PreflightDomain(ctx, domList[i].Domain, ard.PreflightOptions{
			HTTPClient:    s.httpClient,
			TXTLookup:     s.txtLookup,
			AllowLoopback: false,
			AllowPrivate:  false,
			Now:           now,
		})
		if err != nil {
			return nil, err
		}
		domList[i].PreflightScore = rep.ReadinessScore
		domList[i].PreflightGrade = rep.Grade
		if rep.Conformance != nil {
			domList[i].ConformanceValid = rep.Conformance.Valid
		}

		views = append(views, PreflightView{
			Domain:           rep.Domain,
			ReadinessScore:   rep.ReadinessScore,
			Grade:            rep.Grade,
			DiscoveryMethod:  rep.DiscoveryMethod,
			Checks:           rep.Checks,
			Conformance:      rep.Conformance,
			RemediationSteps: rep.RemediationSteps,
			RejectedURNs:     slices.Clone(domList[i].RejectedURNs),
		})
		s.bus.Publish(demo.ProtocolEvent{
			From:     "ard-search",
			To:       rep.Domain,
			Protocol: "PREFLIGHT",
			Kind:     "preflight_done",
			Summary:  fmt.Sprintf("Readiness %d/100 (Grade %s) across %d checks", rep.ReadinessScore, rep.Grade, len(rep.Checks)),
			Status:   "ok",
		})
	}

	s.mu.Lock()
	s.domains = domList
	s.preflights = views
	s.mu.Unlock()
	return views, nil
}

// ExploreAndWatch computes faceted Explore aggregations and generates a signed
// WatchEvent diff (v2.0.0 -> v2.2.0) verified via ard.VerifyWatchHMAC.
func (s *ARDSearchStudio) ExploreAndWatch(ctx context.Context) (map[string]ard.FacetResult, *WatchEventView, error) {
	s.mu.RLock()
	hasCorpus := len(s.publicIndex) > 0
	s.mu.RUnlock()
	if !hasCorpus {
		if _, err := s.CrawlAll(ctx); err != nil {
			return nil, nil, err
		}
	}

	s.mu.RLock()
	corpus := slices.Clone(s.publicIndex)
	if s.policy.HybridPrivate {
		corpus = append(corpus, s.privCorpus...)
	}
	s.mu.RUnlock()

	facets := s.computeFacets(ctx, corpus)
	s.bus.Publish(demo.ProtocolEvent{
		From:     "ard-search",
		To:       "registry",
		Protocol: "EXPLORE",
		Kind:     "facets_computed",
		Summary:  fmt.Sprintf("Computed %d Explore facet dimensions over %d indexed entries", len(facets), len(corpus)),
		Status:   "ok",
	})

	// Build prev (v2.0.0) vs next (v2.2.0) diff for Veloce Espresso MCP.
	var prevEntry *ard.Entry
	for i := range corpus {
		if corpus[i].Entry.Identifier == "urn:air:veloce.example:commerce/espresso:agent" && corpus[i].Entry.Version == "2.0.0" {
			cp := corpus[i].Entry
			prevEntry = &cp
			break
		}
	}
	if prevEntry == nil && len(corpus) > 0 {
		cp := corpus[0].Entry
		prevEntry = &cp
	}

	var watchView *WatchEventView
	if prevEntry != nil {
		now := time.Now().UTC()
		next := *prevEntry
		next.Version = "2.2.0"
		next.UpdatedAt = now.Format(time.RFC3339)
		next.Capabilities = append(slices.Clone(prevEntry.Capabilities), "sustainability.trace")
		next.TrustManifests = slices.Clone(prevEntry.TrustManifests)
		veloceID := s.identities["veloce.example"]
		_ = veloceID.signEntry(&next, now,
			ard.TrustAttestation{Type: "ISO27001", URI: "https://veloce.example/trust/iso27001"},
		)

		eventTypes, changedFields, prevDigest, nextDigest := ard.DiffEntries(prevEntry, &next)
		ev := ard.WatchEvent{
			EventID:       "wev-" + shortID(nextDigest),
			OrgID:         "org-demo",
			Identifier:    next.Identifier,
			Version:       next.Version,
			EventTypes:    eventTypes,
			ChangedFields: changedFields,
			PrevDigest:    prevDigest,
			NextDigest:    nextDigest,
			OccurredAt:    now.Format(time.RFC3339),
			Entry:         &next,
		}
		payload, err := ard.MarshalCanonical(ev)
		if err != nil {
			return facets, nil, err
		}
		jwsSig, hmacSig, digest, err := ard.SignWatchEvent(veloceID.priv, veloceID.kid, s.watchSecret, payload)
		if err != nil {
			return facets, nil, err
		}
		verified := ard.VerifyWatchHMAC(s.watchSecret, payload, hmacSig)

		watchView = &WatchEventView{
			EventID:       ev.EventID,
			Identifier:    ev.Identifier,
			PrevVersion:   prevEntry.Version,
			NextVersion:   next.Version,
			EventTypes:    eventTypes,
			ChangedFields: changedFields,
			PrevDigest:    prevDigest,
			NextDigest:    nextDigest,
			PayloadDigest: digest,
			HMACSignature: hmacSig,
			JWSSigned:     jwsSig != "",
			HMACVerified:  verified,
			OccurredAt:    ev.OccurredAt,
		}
		s.bus.Publish(demo.ProtocolEvent{
			From:     "veloce.example",
			To:       "ard-search",
			Protocol: "WATCH",
			Kind:     "watch_event",
			Summary:  fmt.Sprintf("Signed diff %s→%s (%s) HMAC verified=%v", prevEntry.Version, next.Version, strings.Join(eventTypes, ", "), verified),
			Status:   "ok",
		})
	}

	s.mu.Lock()
	s.facets = facets
	s.watchEvent = watchView
	s.mu.Unlock()
	return facets, watchView, nil
}

func (s *ARDSearchStudio) computeFacets(ctx context.Context, corpus []ard.IndexedEntry) map[string]ard.FacetResult {
	svc := &ard.RegistryService{
		SourceURI:      "https://ard.abcubed3.dev/demo",
		DefaultContext: s.taxonomy.Namespaces,
	}
	resp, err := svc.Explore(ctx, ard.ExploreRequest{
		ResultType: ard.ExploreResultType{
			Facets: []ard.FacetRequest{
				{Field: "type", Limit: 10},
				{Field: "ent:vendorTier", Limit: 10},
				{Field: "$.trustManifests[*].attestations[*].type", Limit: 10},
			},
		},
	}, corpus)
	if err != nil || resp == nil {
		return nil
	}
	return resp.Facets
}

// Reset clears crawled state, search results, preflights, and the event bus.
func (s *ARDSearchStudio) Reset() {
	s.mu.Lock()
	s.policy = defaultPolicy()
	s.domains = initialDomains()
	s.publicIndex = nil
	s.lastSearch = nil
	s.facets = nil
	s.preflights = nil
	s.watchEvent = nil
	s.lastPeerTP = ""
	s.lastPeerFed = ""
	s.mu.Unlock()
	s.bus.Reset()
}

// Snapshot returns a thread-safe deep copy of the studio state for the UI.
func (s *ARDSearchStudio) Snapshot() StudioState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	domains := make([]DomainInfo, len(s.domains))
	for i, d := range s.domains {
		d.RejectedURNs = slices.Clone(d.RejectedURNs)
		d.Attestations = slices.Clone(d.Attestations)
		d.Capabilities = slices.Clone(d.Capabilities)
		d.Warnings = slices.Clone(d.Warnings)
		domains[i] = d
	}
	var searchCopy *SearchView
	if s.lastSearch != nil {
		cp := *s.lastSearch
		cp.Results = slices.Clone(s.lastSearch.Results)
		cp.Referrals = slices.Clone(s.lastSearch.Referrals)
		searchCopy = &cp
	}
	var watchCopy *WatchEventView
	if s.watchEvent != nil {
		cp := *s.watchEvent
		cp.EventTypes = slices.Clone(s.watchEvent.EventTypes)
		cp.ChangedFields = slices.Clone(s.watchEvent.ChangedFields)
		watchCopy = &cp
	}
	return StudioState{
		LLMMode:     s.llmMode,
		Policy:      s.policy,
		Domains:     domains,
		Search:      searchCopy,
		Facets:      s.facets,
		Preflights:  slices.Clone(s.preflights),
		WatchEvent:  watchCopy,
		CorpusCount: len(s.publicIndex),
	}
}

// ValidateManifestResult holds conformance findings and canonical RFC 8785 JCS
// output produced by ValidateManifestJSON.
type ValidateManifestResult struct {
	Report         ard.ConformanceReport `json:"report"`
	CanonicalJSON  string                `json:"canonical_json,omitempty"`
	SHA256Digest   string                `json:"sha256_digest,omitempty"`
	CanonicalError string                `json:"canonical_error,omitempty"`
}

// ValidateManifestJSON runs ARD v1.0 conformance checks and RFC 8785 JCS
// canonicalization against raw manifest JSON bytes and publishes a wire event.
func (s *ARDSearchStudio) ValidateManifestJSON(raw []byte) ValidateManifestResult {
	report := ard.ValidateManifest(raw)
	res := ValidateManifestResult{Report: report}
	canonical, err := ard.Canonicalize(raw)
	if err != nil {
		res.CanonicalError = err.Error()
	} else {
		res.CanonicalJSON = string(canonical)
		res.SHA256Digest = ard.SHA256Digest(canonical)
	}
	status := "ok"
	summary := fmt.Sprintf("Manifest valid (0 errors, %d warning(s), sha256=%s)", report.WarningCount, shortID(res.SHA256Digest))
	if !report.Valid {
		status = "error"
		summary = fmt.Sprintf("Manifest invalid (%d error(s), %d warning(s))", report.ErrorCount, report.WarningCount)
	}
	s.bus.Publish(demo.ProtocolEvent{
		From:     "manifest-lab",
		To:       "ard.ValidateManifest",
		Protocol: "VALIDATE",
		Kind:     "validate",
		Summary:  summary,
		Status:   status,
	})
	return res
}

func formatUSD(cents int64) string {
	neg := cents < 0
	if neg {
		cents = -cents
	}
	s := fmt.Sprintf("$%d.%02d", cents/100, cents%100)
	if neg {
		return "-" + s
	}
	return s
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func shortID(s string) string {
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func pluralY(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}
