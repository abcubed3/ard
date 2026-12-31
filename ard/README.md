# ard — Agentic Resource Discovery (ARD v1.0) Go SDK

[![Go Reference](https://pkg.go.dev/badge/ard.abcubed3.dev.svg)](https://pkg.go.dev/ard.abcubed3.dev)

Zero-dependency Go 1.27 SDK and CLI implementing the **Agentic Resource Discovery (ARD v1.0)** specification using **only the Go standard library**.

## Install

Requires **Go 1.27+**:

```sh
go get ard.abcubed3.dev@v0.1.0
```

CLI:

```sh
go install ard.abcubed3.dev/cmd/ard@v0.1.0
```

## Go SDK Quickstart

```go
package main

import (
	"context"
	"fmt"
	"os"

	"ard.abcubed3.dev"
)

func main() {
	ctx := context.Background()

	if raw, err := os.ReadFile("manifest.json"); err == nil {
		rep := ard.ValidateManifest(raw)
		fmt.Printf("valid=%v errors=%d warnings=%d\n", rep.Valid, rep.ErrorCount, rep.WarningCount)
	}

	preflight, err := ard.PreflightDomain(ctx, "neuronto.com", ard.PreflightOptions{})
	if err != nil {
		panic(err)
	}
	fmt.Printf("grade=%s score=%d method=%s\n", preflight.Grade, preflight.ReadinessScore, preflight.DiscoveryMethod)

	res, err := ard.NewCrawler(ard.CrawlerConfig{}).CrawlDomain(ctx, "neuronto.com", "")
	if err != nil {
		panic(err)
	}
	fmt.Printf("entries=%d depth=%d\n", len(res.Entries), res.DepthReached)
}
```

## Zero-Dependency Guarantee

- `ard/go.mod` contains **zero `require` directives** and **zero `replace` directives**.
- Safe to embed directly into crawlers, registries, MCP servers, A2A agents, and commerce services without pulling external dependencies.

## Features

| Area | Files | Highlights |
| --- | --- | --- |
| **Core Spec & Canonicalization** | `types.go`, `jcs.go` | `Manifest`, `Entry`, closed-schema `TrustManifest`, `DIDDocument`, `MCPServerCard`, RFC 8785 JCS (`Canonicalize`, `ValidateJCS`, `SHA256Digest`) |
| **Identity & Trust (§4.5.1)** | `urn.go`, `jws.go`, `signing.go`, `trust_verifier.go` | Appendix C `urn:air:` URNs (`BuildURN`, `ParseURN`), exact ASCII A-label authority binding (`ContributorMatchesPublisher`), stdlib ES256 JWS sign/verify, `did:web` verification |
| **Conformance (§D.1 / §D.2)** | `conformance.go`, `queries.go` | `ValidateManifest` checking JCS, duplicate keys, mutually exclusive `url`/`data`, closed `trustManifests[]`, and representative queries |
| **Registry Engine (§5.3)** | `registry.go`, `filter.go`, `ebnf.go`, `embeddings.go`, `versions.go` | `RegistryService` hybrid lexical + vector RRF search, SemVer 2.0.0 §4.6 version collapsing, JSON-LD `@context` cross-prefix filtering with RFC 9535 Filter Path Profile, faceted `Explore`, Appendix A EBNF `ListAgents` |
| **Open-Web Crawler & Preflight (§5.1 / §5.2)** | `crawler.go`, `safehttp.go`, `trust_verifier.go` | SSRF-safe `Crawler` covering all 5 discovery mechanisms (`Link` header, HTML `<link>`, dual `/.well-known/*`, `robots.txt` `Agentmap:`, DNS TXT `_catalog._agents`), depth-4 nested sub-catalog traversal, `ETag` 304 caching, `PreflightDomain` |
| **Federation (§5.4 / §5.5)** | `federation.go` | Bounded `<= 1500ms` concurrent `HTTPFederationClient` with circuit breaker, sanitized W3C `traceparent` forwarding, outbound loop protection, §4.6 cross-registry reconciliation |
| **Enterprise & Watch** | `enterprise.go`, `watch.go` | `OrgTaxonomy`, `HybridPolicy`, `EvaluateHybridSearch`, `DiffEntries`, `MatchesIdentifierPattern`, `SignWatchEvent`, `VerifyWatchHMAC` |

## CLI

```sh
ard validate manifest.json
ard preflight example.com
ard crawl example.com
ard search --registry https://registry.example/v1/search "espresso coffee"
```

### Try Against Live ARD Endpoints

Test all four subcommands against public ARD v1.0 registries and publishers from the official [ARD Connect Endpoints](https://agenticresourcediscovery.org/connect/#endpoints) and [ARD Reference Implementations](https://agenticresourcediscovery.org/ref_implementations/) (from a source checkout, replace `ard` with `go run ./ard/cmd/ard`):

```sh
# Search live registries (pass the full /search URL to --registry)
ard search --registry https://agentfinder.github.com/api/v1/search --page-size 5 "weather"
ard search --registry https://huggingface-hf-discover.hf.space/search --page-size 5 "summarize pdf"
ard search --registry https://neuronto.com/search --federation auto --page-size 5 "extract text from a pdf"

# Domain readiness preflight & catalog crawl
ard preflight neuronto.com
ard crawl neuronto.com
ard crawl ora.ai

# Validate a live manifest locally
curl -sS https://neuronto.com/.well-known/ai-catalog.json -o /tmp/neuronto-catalog.json
ard validate /tmp/neuronto-catalog.json
```

| Service | `preflight` / `crawl` domain | `search` (`--registry`) URL | Notes |
| --- | --- | --- | --- |
| **GitHub Agent Finder** | — | `https://agentfinder.github.com/api/v1/search` | Search registry only (no `/.well-known/*` manifest) |
| **Hugging Face Discover** | — | `https://huggingface-hf-discover.hf.space/search` | Search registry only (no `/.well-known/*` manifest) |
| **Neuronto** | `neuronto.com` | `https://neuronto.com/search` | Publisher + federated registry (`ai-catalog.json` & `ard.json`, nested crawl) |
| **Ora Directory** | `ora.ai` | `https://ora.ai/api/ard/search` | Publisher + registry |
| **Desvela** | `desvela.dev` | `https://registry.desvela.dev/search` | Publisher + registry |
| **Nevermined** | `api.live.nevermined.app` | — | Publisher with nested sub-catalogs |

## Testing & Fuzzing

```sh
go test -race ./...
go test -fuzz=FuzzValidateManifest -fuzztime=10s .
```

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
