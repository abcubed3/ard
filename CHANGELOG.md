# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) for its published Go submodule (`ard/v0.x.y` for `ard.abcubed3.dev`).

## [Unreleased]

## [0.1.0] - 2026-12-31

### Added

- feat: initial zero-dependency ARD v1.0 Go SDK (`ard.abcubed3.dev`) covering manifests, RFC 8785 JCS, Appendix C `urn:air:` URNs, ES256 JWS `did:web` verification, §D.1/§D.2 conformance validation, 5-mechanism SSRF-safe crawler, hybrid lexical + vector RRF registry engine, bounded peer federation, enterprise `HybridPolicy` governance, and signed watch events
- feat(cli): add zero-dependency `ard` CLI (`cmd/ard`) with `validate`, `preflight`, `crawl`, and `search` subcommands
- feat(samples): add standalone Go ADK `ard-search` studio sample with native HTTP/SSE server and lean in-browser Go WebAssembly bundle
- feat(site): update `site/ard` marketing site, WebMCP tools, and embedded ARD Search Studio WASM demo
- feat(tools,ci): add zero-dependency `tools/` CLI (`version`, `changelog`, `tag`, `check`, `release`) and GitHub Actions CI/Verify/Release workflows
