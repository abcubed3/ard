// Package ard implements the Agentic Resource Discovery (ARD v1.0) Go SDK
// using only the Go standard library.
//
// Core model and canonicalization types include [Manifest], [Entry], and
// [TrustManifest], with RFC 8785 JSON Canonicalization Scheme (JCS) helpers
// ([Canonicalize]) and §D.1/§D.2 conformance validation via [ValidateManifest].
//
// Open-web discovery and trust verification are provided by [Crawler],
// [NewCrawler], [PreflightDomain], [BuildURN], [ParseURN], [SignTrustManifest],
// and [VerifyEntryTrustWithOptions].
//
// Registry indexing, faceted exploration, bounded peer federation, enterprise
// governance, and signed change detection are implemented by [RegistryService],
// [HTTPFederationClient], [EvaluateHybridSearch], [DiffEntries], and
// [SignWatchEvent].
//
// Quick start:
//
//	rep := ard.ValidateManifest(rawManifestJSON)
//	preflight, err := ard.PreflightDomain(ctx, "neuronto.com", ard.PreflightOptions{})
//	res, err := ard.NewCrawler(ard.CrawlerConfig{}).CrawlDomain(ctx, "neuronto.com", "")
package ard
