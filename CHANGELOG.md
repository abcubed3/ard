# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) for its published Go submodule (`ard/v0.x.y` for `ard.abcubed3.dev`).

## [0.2.0] - 2026-12-31

### Added

- feat(docs,site,demo): add live ARD endpoints, dogfooded catalogs, recipes, and Manifest Lab (9adeeca)

### Changed

- ci: consolidate verify workflow and gate static deploy on static paths (095b725)
- Add zero-dependency githooks, CI task parity, and AGENTS.md (d6b5de5)
- ci: add govulncheck to samples verification job and Taskfile (6a2cf36)
- ci(release): adopt GoReleaser with checksums and provenance attestation (6be4361)
- ci: enable gofmt in golangci-lint v2 and enforce formatting in CI (a9570b2)
- ci: dispatch CI workflow after preparing release PR (13d6c15)
- ci(release): downgrade release job pull-requests permission to read (e323538)
- ci: use golangci-lint-action prebuilt binary and cache Go tools (4ca3c12)

### Fixed

- fix(tools): resolve gosec G602 false positives in repo CLI subcommand dispatch (c0c9492)
- fix(tools): guard subArgs slice in repo CLI run() for gosec G602 (60dee2b)
- fix(tools): split len(args) < 1 guards to satisfy gosec G602 (0062088)
- fix(tools): extract splitSubcommand helper to satisfy gosec G602 (34fbc25)

## [Unreleased]

## [0.1.0] - 2026-12-31

### Added

- feat: initial zero-dependency ARD v1.0 Go SDK (`ard.abcubed3.dev`) covering manifests, RFC 8785 JCS, Appendix C `urn:air:` URNs, ES256 JWS `did:web` verification, §D.1/§D.2 conformance validation, 5-mechanism SSRF-safe crawler, hybrid lexical + vector RRF registry engine, bounded peer federation, enterprise `HybridPolicy` governance, and signed watch events
- feat(cli): add zero-dependency `ard` CLI (`cmd/ard`) with `validate`, `preflight`, `crawl`, and `search` subcommands
- feat(samples): add standalone Go ADK `ard-search` studio sample with native HTTP/SSE server and lean in-browser Go WebAssembly bundle
- feat(site): update `site/ard` marketing site, WebMCP tools, and embedded ARD Search Studio WASM demo
- feat(tools,ci): add zero-dependency `tools/` CLI (`version`, `changelog`, `tag`, `check`, `release`) and GitHub Actions CI/Verify/Release workflows
