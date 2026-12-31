# AGENTS.md — Contributor & Coding Agent Guide

This repository hosts the zero-dependency Go 1.27 SDK and CLI for **Agentic Resource Discovery (ARD v1.0)** (`ard.abcubed3.dev`), organized as a Go workspace (`go.work`).

## Repository Layout

| Path | Purpose | Module / Boundary |
| --- | --- | --- |
| `ard/` | Published Go SDK (`ard.abcubed3.dev`) and CLI (`ard/cmd/ard`) | Included in `go.work`; **must remain zero-dependency** |
| `tools/` | Repository automation CLI (`version`, `changelog`, `tag`, `check`, `release`) | Included in `go.work`; **must remain zero-dependency** |
| `samples/` | Standalone Go ADK sample (`ard-search`) and web security tests | Excluded from `go.work`; always run with `GOWORK=off` |
| `site/ard/` | Static marketing site, WebMCP tools, and in-browser Go WASM demo (`/demo/`) | Synced demo assets checked by `./scripts/check-demo-a11y-sync.sh` |
| `scripts/` | WASM build (`build-site-wasm.sh`) and demo asset sync check (`check-demo-a11y-sync.sh`) | Bash scripts with `set -euo pipefail` |
| `.githooks/` | Repository-managed Git hooks (`pre-commit`) | Zero external hook-manager dependencies |

## One-Time Local Setup

Enable the repository-managed Git hooks once per clone:

```bash
task hooks:install
```

This sets `git config core.hooksPath .githooks` and verifies that `.githooks/pre-commit` is executable.

### CI-Pinned Tool Versions

Match `.github/workflows/verify.yml` by installing these exact tool versions:

- **Go**: `1.27` (see `go.work`)
- **Node.js**: `24`
- **`golangci-lint`**: `v2.16.0`
- **`govulncheck`**: `v1.11.0`
- **`gorelease`**: `v0.0.0-20261221221335-b60be12c2001`

Install the pinned Go tools with:

```bash
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
go install golang.org/x/exp/cmd/gorelease@v0.0.0-20261221221335-b60be12c2001
```

If a required tool is missing, local hooks and `task` targets fail fast with the exact `go install` command rather than silently skipping checks.

## Fast Pre-Commit Hook Behavior

`.githooks/pre-commit` inspects staged paths (`git diff --cached --name-only`) and runs only the matching fast checks:

- **Staged `*.go` files**: verifies formatting with `gofmt -l`.
- **Staged changes in `ard/`, `tools/`, `samples/`, or `.golangci.yml`**: runs `golangci-lint run -c .golangci.yml ./...` on each affected module (using `GOWORK=off` for `samples/`).
- **Staged demo assets** (`samples/shared/demo-a11y.css`, `samples/ard-search/web/{demo-a11y.css,styles.css,app.js}`, `site/ard/demo/{demo-a11y.css,styles.css,app.js}`, or `scripts/check-demo-a11y-sync.sh`): runs `./scripts/check-demo-a11y-sync.sh`.
- **Staged site JS files** (`site/**/*.js`): runs `node --check`.
- **Staged `CHANGELOG.md`**: runs `go run ./tools/cmd/repo check changelog`.

Slower suites (`check:fuzz`, `check:gorelease`, `check:standalone`, `check:vuln`, and full race tests) are intentionally reserved for `task check:ci`.

## Full Pre-Push / CI Verification

Before opening or updating a pull request, run the full CI parity target:

```bash
task check:ci
```

`task check:ci` (and `task release:verify`) executes every check enforced by `.github/workflows/verify.yml`:

| Command | What It Checks |
| --- | --- |
| `task test` | `go test -race ./ard/... ./tools/...` |
| `task check:fmt` | Check Go formatting (`golangci-lint fmt --diff`) across `./ard`, `./tools`, and `./samples` |
| `golangci-lint` (`ard/`, `tools/`) | Lint workspace modules against `.golangci.yml` |
| `task check:vuln` | `govulncheck ./...` across `./ard` and `./tools` |
| `task check:docs` | README alignment, `ard/doc.go` links, and runnable GoDoc `Example*` tests |
| `task check:changelog` | `CHANGELOG.md` structure, ISO dates, version coverage, and docs links |
| `task check:demo-a11y` | `./scripts/check-demo-a11y-sync.sh` (demo CSS/JS mirror sync) |
| `task check:standalone` | Standalone `GOWORK=off` isolation, hygiene, and tests for `ard/` |
| `task check:gorelease` | `gorelease` API compatibility checks on `ard.abcubed3.dev` |
| `task check:samples` | `GOWORK=off` race tests, `golangci-lint fmt/run`, and `govulncheck` in `samples/`, plus `node --test samples/web_security_test.mjs` |
| `task check:site-js` | `node --check` on `site/ard/script.js`, `site/ard/webmcp.js`, and `site/ard/demo/app.js` |
| `task check:fuzz` | Bounded Go fuzz targets across workspace modules (`FUZZTIME=15s` by default) |

If you modify demo assets under `samples/shared/` or `samples/ard-search/web/`, run `task site:wasm` (or `./scripts/build-site-wasm.sh`) to rebuild the WASM binary and resync `site/ard/demo/` copies before committing.
