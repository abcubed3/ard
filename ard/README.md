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

## Testing & Fuzzing

```sh
go test -race ./...
go test -fuzz=FuzzValidateManifest -fuzztime=10s .
```

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
