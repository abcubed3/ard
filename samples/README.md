# Interactive Go ADK Samples for `ard.abcubed3.dev`

Standalone, unpublished Go module (`samples/go.mod`) showcasing **ARD v1.0** driven by **Google ADK for Go (`google.golang.org/adk/v2`)**.

> This module is intentionally excluded from the root module so the published zero-dependency SDK (`ard.abcubed3.dev`) stays lightweight and unaffected by ADK/Gemini dependencies.

## Included Samples

| Sample | Folder | Default URL | Marketing Site Target | Highlights |
| --- | --- | --- | --- | --- |
| **ARD Search Studio** | [`ard-search/`](./ard-search/) | `http://127.0.0.1:8091` | `site/ard` | 3 live `did:web`-signed ARD domains (`Link` header, nested `/.well-known/ai-catalog.json`, `robots.txt` `Agentmap:`), §4.5.1 anti-squatting rejection, hybrid lexical + vector RRF search, private/public `HybridPolicy`, bounded peer federation with §4.6 reconciliation, `PreflightDomain` scoring, clickable `Explore` facets, Copy URN, **Run Full Tour**, live **Manifest Lab** (`POST /api/validate` + RFC 8785 JCS canonicalizer), wire feed protocol filters, `/` search shortcut, and signed `WatchEvent` diffs. |

## Quick Start

The sample works **out of the box with zero API keys** using a deterministic mock `model.LLM` that drives the real ADK-Go `runner.Run` + `functiontool` loop. Set `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) to switch seamlessly to live Gemini.

```sh
# Run ARD Search Studio
task sample:ard
# or: (cd samples && GOWORK=off go run ./ard-search)

# Force deterministic mock mode even when GEMINI_API_KEY is set
(cd samples && GOWORK=off go run ./ard-search -mock-llm)

# Run sample tests (-race), linting, and web security tests
task check:samples
```

## In-Browser WebAssembly Build (`site/ard`)

`ard-search` compiles to a lean, server-free `js/wasm` bundle (excluding `google.golang.org/adk/v2` and `net.Listen` via `//go:build !js` / `//go:build js && wasm`) embedded directly into the marketing site under `/demo/`:

```sh
task site:wasm
# or: ./scripts/build-site-wasm.sh
```

- `site/ard/demo/ard-search.wasm` runs all 3 ARD v1.0 publisher domains, `did:web` verification, federated peer search, preflight scoring, and signed watch diffs entirely in-browser over `demo.InMemRouter`.

## Shared Flags & Environment Variables

| Flag / Env | Default | Purpose |
| --- | --- | --- |
| `-addr` / `PORT` | `127.0.0.1:8091` | Listen address (`PORT` overrides default for Cloud Run). |
| `-mock-llm` | `false` | Force offline deterministic mock ADK model. |
| `-model` | `gemini-3.8-flash` | Gemini model name when `GEMINI_API_KEY` or `GOOGLE_API_KEY` is set. |
| `-allow-origin` | `""` | Extra comma-separated CORS origins (allows `https://ard.abcubed3.dev`, `https://ard-abcubed3dev.web.app`, and `localhost`/`127.0.0.1` by default). |

## Embedding in Marketing Site (`site/ard`)

The web UI uses the marketing site's design tokens and supports:
- **`?embed=1`** — hides the standalone header bar and posts `{ type: "ard-demo-resize", sample: "ard-search", height }` to `window.parent` via `postMessage` for auto-sizing iframes.
- **`?api=<backend-origin>`** — points same-origin `fetch()` and `EventSource` SSE calls to a subpath proxy when the static UI is hosted separately.
