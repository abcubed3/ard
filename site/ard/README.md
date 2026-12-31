# ARD for Go marketing site

A dependency-free static landing page. Serve it from the `site/` directory with:

```sh
python3 -m http.server 8000
```

From the `site` directory, open <http://localhost:8000/ard/>.

Production host: <https://ard-abcubed3dev.web.app/>

This page describes the zero-dependency ARD v1.0 Go SDK (`ard.abcubed3.dev`) and CLI (`ard.abcubed3.dev/cmd/ard`). The install panel switches between the Go SDK and ARD CLI; the mobile navigation and command copy control use plain JavaScript.

## In-Browser WASM Demo

Run `task site:wasm` (or `./scripts/build-site-wasm.sh`) to build the lean `ard-search.wasm` bundle into `site/ard/demo/` and sync `demo-a11y.css`, `styles.css`, and `app.js`, then open <http://localhost:8000/ard/demo/> (or click **Launch ARD Search Studio** on the landing page). Built `.wasm` and `wasm_exec.js` artifacts are gitignored and rebuilt automatically in `.github/workflows/static.yml`.

## WebMCP

`webmcp.js` registers 6 ARD tools via `document.modelContext` (falling back to `navigator.modelContext` for early preview builds) when supported by the browser, and no-ops otherwise:

- `ard_get_sdk_overview` — returns SDK version metadata, `go-import`/`go-source` tags, active install target, governance highlights, and doc links.
- `ard_list_packages` — lists ARD capabilities and source files with optional case-insensitive `query` filtering.
- `ard_get_protocol_flow` — returns the 4-step ARD discovery pipeline (`step` or `stage` filter supported).
- `ard_select_install_module` — switches the install panel between `sdk` and `cli`.
- `ard_copy_install_command` — optionally switches to `sdk` or `cli`, scrolls to `#get-started`, and copies the Go install command.
- `ard_navigate_section` — scrolls smoothly to `top`, `capabilities`, `journey`, `production`, `live-demo`, or `get-started`.
