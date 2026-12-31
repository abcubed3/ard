# ard.abcubed3.dev — ARD v1.0 Go SDK & Workspace

Zero-dependency Go 1.27 SDK and CLI implementing the **Agentic Resource Discovery (ARD v1.0)** specification, organized as a Go workspace (`go.work`).

## Repository Layout

| Path | Purpose |
| --- | --- |
| [`ard/`](./ard/) | Published zero-dependency Go module (`ard.abcubed3.dev`) and CLI (`ard/cmd/ard`) |
| [`samples/`](./samples/) | Standalone Go ADK sample ([`ard-search`](./samples/ard-search/)) excluded from `go.work` |
| [`site/ard/`](./site/ard/) | Marketing site, WebMCP tools, and embedded in-browser Go WASM demo (`/demo/`) |
| [`tools/`](./tools/) | Zero-dependency repository CLI (`version`, `changelog`, `tag`, `check`, `release`) |
| [`scripts/`](./scripts/) | WASM build and demo accessibility stylesheet sync scripts |

## Install

```bash
go get ard.abcubed3.dev@v0.1.0
go install ard.abcubed3.dev/cmd/ard@v0.1.0
```

Prebuilt cross-platform `ard` CLI archives (`linux`, `darwin`, `windows` for `amd64`/`arm64`) and `checksums.txt` are also published on [GitHub Releases](https://github.com/abcubed3/ard/releases).

### Verifying Release Artifacts

Download the target archive and `checksums.txt` from a GitHub Release, then verify both the SHA-256 checksum and the GitHub Actions SLSA build provenance attestation:

```bash
sha256sum --ignore-missing -c checksums.txt
gh attestation verify ard_<version>_<os>_<arch>.tar.gz --repo abcubed3/ard
gh attestation verify checksums.txt --repo abcubed3/ard
```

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

### Local Release Snapshot Testing

Validate `.goreleaser.yaml` and build local cross-platform archives plus `checksums.txt` into `dist/` without publishing:

```bash
goreleaser check
goreleaser release --snapshot --clean
```

See [AGENTS.md](./AGENTS.md) for local hook setup, CI-pinned tool versions, and verification workflows, [ard/README.md](./ard/README.md) for the SDK package map, [CHANGELOG.md](./CHANGELOG.md) for release notes, and [SECURITY.md](./SECURITY.md) for security boundaries and reporting.

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
