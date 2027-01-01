# ARD v1.0 Go SDK

Zero-dependency Go 1.27 SDK and CLI implementing the **Agentic Resource Discovery (ARD v1.0)** specification.

## Install

```bash
go get ard.abcubed3.dev@v0.2.0
go install ard.abcubed3.dev/cmd/ard@v0.2.0
```

Prebuilt cross-platform `ard` CLI archives (`linux`, `darwin`, `windows` for `amd64`/`arm64`) and `checksums.txt` are also published on [GitHub Releases](https://github.com/abcubed3/ard/releases).

## Try the CLI on Live ARD Endpoints

You can test the `ard` CLI immediately against public ARD v1.0 registries and publishers listed in the official [ARD Connect Endpoints](https://agenticresourcediscovery.org/connect/#endpoints) and [ARD Reference Implementations](https://agenticresourcediscovery.org/ref_implementations/). From a source checkout, replace `ard` with `go run ./ard/cmd/ard`.

```bash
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

	// 1. Validate a local manifest against ARD v1.0 §D.1/§D.2 and RFC 8785 JCS.
	if raw, err := os.ReadFile("manifest.json"); err == nil {
		rep := ard.ValidateManifest(raw)
		fmt.Printf("manifest valid=%v errors=%d warnings=%d\n", rep.Valid, rep.ErrorCount, rep.WarningCount)
	}

	// 2. Score domain readiness across all 5 §5.1 discovery mechanisms.
	preflight, err := ard.PreflightDomain(ctx, "neuronto.com", ard.PreflightOptions{})
	if err != nil {
		panic(err)
	}
	fmt.Printf("preflight grade=%s score=%d method=%s\n", preflight.Grade, preflight.ReadinessScore, preflight.DiscoveryMethod)

	// 3. Crawl open-web manifests and follow nested sub-catalogs (depth <= 4).
	res, err := ard.NewCrawler(ard.CrawlerConfig{}).CrawlDomain(ctx, "neuronto.com", "")
	if err != nil {
		panic(err)
	}
	fmt.Printf("crawled %d entries (depth=%d)\n", len(res.Entries), res.DepthReached)
}
```

> `ard.abcubed3.dev` dogfoods ARD v1.0 directly via [`site/ard/.well-known/ai-catalog.json`](./site/ard/.well-known/ai-catalog.json), byte-identical [`site/ard/.well-known/ard.json`](./site/ard/.well-known/ard.json), and [`site/ard/robots.txt`](./site/ard/robots.txt) (`Agentmap:`).

## Documentation & Resources

| Resource | Description |
| --- | --- |
| [`ard/README.md`](./ard/README.md) | Go SDK package map, CLI usage, and live endpoint guide |
| [`samples/README.md`](./samples/README.md) | Standalone Go ADK sample workspace and shared flags |
| [`samples/ard-search/README.md`](./samples/ard-search/README.md) | ARD Search Studio features, Manifest Lab, and local run instructions |
| [`AGENTS.md`](./AGENTS.md) | Contributor setup, hooks, CI-pinned tools, and verification workflow |
| [`CHANGELOG.md`](./CHANGELOG.md) | Release history and Keep a Changelog notes |
| [`SECURITY.md`](./SECURITY.md) | Security boundaries, SSRF protections, and reporting |
| [pkg.go.dev/ard.abcubed3.dev](https://pkg.go.dev/ard.abcubed3.dev) | Published Go API reference and runnable examples |
| [ard.abcubed3.dev/demo/](https://ard.abcubed3.dev/demo/) | Interactive in-browser Go WebAssembly sandbox |

## Common Tasks

```bash
task hooks:install     # Configure Git to use .githooks/pre-commit (run once per clone)
task test              # Run race tests across ./ard and ./tools
task check:ci          # Run all verification checks enforced in CI
task sample:ard        # Run ARD Search Studio sample (http://127.0.0.1:8091)
task site:wasm         # Build site/ard/demo/ard-search.wasm and sync demo assets
task check:samples     # Run sample race tests, lint, and web security tests
task check:standalone  # Verify GOWORK=off isolation, LICENSE, and module invariants
task check:gorelease   # Check API compatibility with gorelease
task check:fuzz        # Run discovered Go fuzz targets
```

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
