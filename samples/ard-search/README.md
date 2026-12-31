# ARD Search Studio

Interactive **Agentic Resource Discovery (ARD v1.0)** sample powered by `ard.abcubed3.dev` and **Google ADK for Go (`google.golang.org/adk/v2`)**, compiling cleanly to both a native HTTP/SSE server and a lean in-browser Go WebAssembly bundle (`site/ard/demo/ard-search.wasm`).

## What It Demonstrates

- **3 open-web publisher domains** served over an in-memory `http.RoundTripper` (`demo.InMemRouter`) with real ECDSA P-256 `did:web` keys:
  - `veloce.example` — HTTP `Link` header (`rel="ai-catalog"`), dual-versioned entry (`1.4.2` A2A & `2.0.0` MCP), `SOC2-Type2` + `Verified-Merchant` attestations.
  - `apex-tools.example` — `/.well-known/ai-catalog.json` with a nested sub-catalog (depth traversal) plus an unsigned cross-domain squatted entry (`urn:air:rival-corp.example:fake/hijack:agent`) rejected under **§4.5.1**.
  - `atlas-data.example` — `robots.txt` `Agentmap:` + DNS TXT `_catalog._agents.atlas-data.example`.
- **1 federated peer registry** (`https://peer-registry.example/v1/search`) indexing `veloce.example` at **`v2.1.0`** (reconciled over local `v2.0.0` via **§4.6**) and verifying outbound `federation="none"` loop protection + sanitized W3C `traceparent` forwarding.
- **Enterprise hybrid policy & private corpus** (`ard.OrgTaxonomy` + `ard.EvaluateHybridSearch`) with adjustable federation mode, spend cap, `SOC2-Type2`, and §4.5.1 publisher verification toggles.
- **Preflight readiness & §D.1/§D.2 conformance** via `ard.PreflightDomain`.
- **Manifest Lab** (`POST /api/validate` / WASM `validateManifest`) — paste any ARD v1.0 JSON or load built-in presets (`Valid ARD v1.0`, `Unsorted JCS`, `url + data Conflict`), run live `ard.ValidateManifest`, format as canonical RFC 8785 JCS with SHA-256 digest, and copy the matching `ard validate` CLI command.
- **Developer-experience controls** — one-click **Run Full Tour** (Crawl → Search → Preflight → Explore & Watch), clickable `Explore` facet buckets, per-result **Copy URN** buttons, protocol-filtered **Live Wire Feed** with event count badge, and `/` keyboard shortcut to focus search.
- **Faceted `Explore` & signed `WatchEvent` diffs** via `ard.DiffEntries`, `ard.SignWatchEvent` (ES256 JWS + HMAC-SHA256), and `ard.VerifyWatchHMAC`.

## Run Locally

```sh
# Native ADK server (zero API keys required; uses deterministic mock LLM)
task sample:ard
# or: (cd samples && GOWORK=off go run ./ard-search)

# Force mock LLM even when GEMINI_API_KEY / GOOGLE_API_KEY is set
(cd samples && GOWORK=off go run ./ard-search -mock-llm)
```

Open <http://127.0.0.1:8091>.
