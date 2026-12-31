# ard.abcubed3.dev — ARD v1.0 Go SDK

Zero-dependency Go 1.27 SDK and CLI implementing the **Agentic Resource Discovery (ARD v1.0)** specification.

Companion to [`ucp.abcubed3.dev`](https://ucp.abcubed3.dev) (commerce) and [`ap2.abcubed3.dev`](https://ap2.abcubed3.dev) (payments & verifiable trust).

## Features

- **Core Spec & Canonicalization:** `Manifest`, `Entry`, closed-schema `TrustManifest`, `DIDDocument`, `MCPServerCard`, RFC 8785 JSON Canonicalization Scheme (`Canonicalize`, `ValidateJCS`, `SHA256Digest`).
- **Identity & Trust (§4.5.1):** Strict Appendix C `urn:air:` URNs (`BuildURN`, `ParseURN`), exact ASCII A-label authority binding (`ContributorMatchesPublisher`), stdlib ES256 JWS sign/verify (`SignTrustManifest`, `VerifyTrustManifest`, `SignES256JWS`, `VerifyES256JWS`), and `did:web` verification (`VerifyEntryTrustWithOptions`).
- **Conformance (§D.1 / §D.2):** `ValidateManifest` checking JCS, duplicate keys, mutually exclusive `url`/`data`, closed `trustManifests[]`, and representative queries.
- **Registry Engine (§5.3):** `RegistryService` implementing hybrid lexical + vector RRF search, SemVer 2.0.0 §4.6 version collapsing, JSON-LD `@context` cross-prefix filtering with RFC 9535 Filter Path Profile, faceted `Explore`, and Appendix A EBNF `ListAgents`.
- **Open-Web Crawler & Preflight (§5.1 / §5.2):** SSRF-safe `Crawler` supporting all 5 discovery mechanisms (`Link` header, HTML `<link>`, dual `/.well-known/*`, `robots.txt` `Agentmap:`, DNS TXT `_catalog._agents`), depth-4 nested sub-catalog traversal with cycle detection, `ETag` 304 conditional fetches, and pluggable `FallbackSynthesizer`, `EntryAttestorConfig`, and `PreflightProbe` hooks.
- **Federation (§5.4 / §5.5):** Bounded `<= 1500ms` concurrent `HTTPFederationClient` with circuit breaker, sanitized W3C `traceparent` forwarding, outbound loop protection, and §4.6 cross-registry version reconciliation.
- **Enterprise Private/Hybrid & Watch:** `OrgTaxonomy`, `HybridPolicy`, `EvaluateHybridSearch`, `DiffEntries`, `MatchesIdentifierPattern`, `SignWatchEvent`, and `VerifyWatchHMAC`.

## Install

```bash
go get ard.abcubed3.dev
```

## CLI

```bash
go install ard.abcubed3.dev/cmd/ard@latest

ard validate manifest.json
ard preflight example.com
ard crawl example.com
ard search --registry https://registry.buyrail.ai/v1/search "organic coffee"
```

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
