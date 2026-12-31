# ARD for Go marketing site

A dependency-free static landing page. Serve it from the `site/` directory with:

```sh
python3 -m http.server 8000
```

From the `site` directory, open <http://localhost:8000/ard/>.

Production host: <https://ard-abcubed3dev.web.app/>

This page describes the zero-dependency ARD v1.0 Go SDK (`ard.abcubed3.dev`) and CLI (`ard.abcubed3.dev/cmd/ard`). The install panel switches between the Go SDK and ARD CLI; the **Try in 30 Seconds** recipes panel switches across live `Search`, `Preflight`, `Crawl`, `Validate`, and `Go SDK` snippets; and mobile navigation and command copy controls use plain JavaScript.

## Dogfooded ARD v1.0 Catalog

`ard.abcubed3.dev` publishes its own conformant ARD v1.0 discovery files:

- [`/.well-known/ai-catalog.json`](./.well-known/ai-catalog.json) and byte-identical [`/.well-known/ard.json`](./.well-known/ard.json) (canonical RFC 8785 JCS describing the Go SDK, `ard` CLI, and WASM demo).
- [`/robots.txt`](./robots.txt) with `Agentmap: https://ard.abcubed3.dev/.well-known/ai-catalog.json`.
- `Link: <https://ard.abcubed3.dev/.well-known/ai-catalog.json>; rel="ai-catalog"` HTTP header on `/` and `<link rel="ai-catalog">` in `index.html`.

## In-Browser WASM Demo

Run `task site:wasm` (or `./scripts/build-site-wasm.sh`) to build the lean `ard-search.wasm` bundle into `site/ard/demo/` and sync `demo-a11y.css`, `styles.css`, and `app.js`, then open <http://localhost:8000/ard/demo/> (or click **Launch ARD Search Studio** on the landing page). Built `.wasm` and `wasm_exec.js` artifacts are gitignored and rebuilt automatically in `.github/workflows/static.yml`.

## WebMCP

`webmcp.js` registers 7 ARD tools via `document.modelContext` (falling back to `navigator.modelContext` for early preview builds) when supported by the browser, and no-ops otherwise:

- `ard_get_sdk_overview` — returns SDK version metadata, `go-import`/`go-source` tags, active install target, governance highlights, and doc links.
- `ard_list_packages` — lists ARD capabilities and source files with optional case-insensitive `query` filtering.
- `ard_get_protocol_flow` — returns the 4-step ARD discovery pipeline (`step` or `stage` filter supported).
- `ard_select_install_module` — switches the install panel between `sdk` and `cli`.
- `ard_copy_install_command` — optionally switches to `sdk` or `cli`, scrolls to `#get-started`, and copies the Go install command.
- `ard_navigate_section` — scrolls smoothly to `top`, `capabilities`, `journey`, `production`, `live-demo`, or `get-started`.
- `ard_list_live_endpoints` — returns the curated list of live public ARD v1.0 registries and publishers for testing `search`, `preflight`, `crawl`, and `validate`.
