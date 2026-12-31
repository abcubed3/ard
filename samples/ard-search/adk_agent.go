//go:build !js

package main

import (
	"context"
	"fmt"
	"iter"
	"strings"

	"github.com/abcubed3/ard/samples/internal/demo"
	adkagent "google.golang.org/adk/v2/agent"
	"google.golang.org/adk/v2/agent/llmagent"
	"google.golang.org/adk/v2/model"
	"google.golang.org/adk/v2/runner"
	"google.golang.org/adk/v2/tool"
	"google.golang.org/adk/v2/tool/functiontool"
)

type ardEmptyArgs struct{}

type crawlResult struct {
	Domains []DomainInfo `json:"domains"`
}

type searchArgs struct {
	Query string `json:"query" jsonschema:"Natural language search query for ARD discovery"`
}

type preflightResult struct {
	Preflights []PreflightView `json:"preflights"`
}

type exploreWatchResult struct {
	FacetCount int             `json:"facet_count"`
	WatchEvent *WatchEventView `json:"watch_event,omitempty"`
}

type searchAgent struct {
	studio *ARDSearchStudio
	runner *runner.Runner
	mode   string
}

func newSearchAgent(ctx context.Context, studio *ARDSearchStudio, modelName string, forceMock bool) (*searchAgent, error) {
	crawlTool, err := functiontool.New(functiontool.Config{
		Name:        "crawl_domains",
		Description: "Crawl all 3 simulated ARD v1.0 publisher domains (HTTP Link header, /.well-known/ai-catalog.json sub-catalog, robots.txt Agentmap), verify did:web ES256 JWS signatures, and reject squatted URNs (§4.5.1).",
	}, func(actx adkagent.Context, _ ardEmptyArgs) (crawlResult, error) {
		doms, err := studio.CrawlAll(actx)
		if err != nil {
			return crawlResult{}, err
		}
		return crawlResult{Domains: doms}, nil
	})
	if err != nil {
		return nil, err
	}

	searchTool, err := functiontool.New(functiontool.Config{
		Name:        "search_registry",
		Description: "Run hybrid lexical+vector RRF search over indexed ARD entries with optional private enterprise HybridPolicy guardrails and bounded federated peer fan-out (§4.6 reconciliation).",
	}, func(actx adkagent.Context, args searchArgs) (SearchView, error) {
		view, err := studio.Search(actx, args.Query)
		if err != nil {
			return SearchView{}, err
		}
		return *view, nil
	})
	if err != nil {
		return nil, err
	}

	preflightTool, err := functiontool.New(functiontool.Config{
		Name:        "preflight_domains",
		Description: "Run ard.PreflightDomain readiness scoring and §D.1/§D.2 conformance validation across all 3 publisher domains.",
	}, func(actx adkagent.Context, _ ardEmptyArgs) (preflightResult, error) {
		views, err := studio.PreflightAll(actx)
		if err != nil {
			return preflightResult{}, err
		}
		return preflightResult{Preflights: views}, nil
	})
	if err != nil {
		return nil, err
	}

	exploreTool, err := functiontool.New(functiontool.Config{
		Name:        "explore_and_watch",
		Description: "Compute faceted ARD Explore aggregations and generate a signed WatchEvent diff (v2.0.0 -> v2.2.0) verified via VerifyWatchHMAC.",
	}, func(actx adkagent.Context, _ ardEmptyArgs) (exploreWatchResult, error) {
		facets, watch, err := studio.ExploreAndWatch(actx)
		if err != nil {
			return exploreWatchResult{}, err
		}
		return exploreWatchResult{FacetCount: len(facets), WatchEvent: watch}, nil
	})
	if err != nil {
		return nil, err
	}

	statusTool, err := functiontool.New(functiontool.Config{
		Name:        "get_studio_state",
		Description: "Inspect the current ARD Search Studio state including policy settings, crawled domains, and corpus count.",
	}, func(_ adkagent.Context, _ ardEmptyArgs) (StudioState, error) {
		return studio.Snapshot(), nil
	})
	if err != nil {
		return nil, err
	}

	mock := &ardSearchMockLLM{}
	llm, mode, err := demo.NewGeminiOrMockModel(ctx, modelName, forceMock, mock)
	if err != nil {
		return nil, err
	}
	studio.SetLLMMode(mode)

	ag, err := llmagent.New(llmagent.Config{
		Name:        "ard_search_agent",
		Model:       llm,
		Description: "ARD v1.0 discovery, verification, search, federation, preflight, and watch studio agent.",
		Instruction: "You are the ARD Search Studio assistant. Use the provided tools to crawl and verify ARD v1.0 domains, run hybrid RRF + federated searches, evaluate domain preflight readiness and §D.1/§D.2 conformance, and compute Explore facets and signed WatchEvent diffs.",
		Tools: []tool.Tool{
			crawlTool,
			searchTool,
			preflightTool,
			exploreTool,
			statusTool,
		},
	})
	if err != nil {
		return nil, err
	}

	r, err := runner.NewInMemory("ard-search", ag)
	if err != nil {
		return nil, err
	}
	return &searchAgent{studio: studio, runner: r, mode: mode}, nil
}

// ardSearchMockLLM is a deterministic offline model.LLM that drives the ADK
// runner and functiontool loop when no Gemini API key is configured.
type ardSearchMockLLM struct{}

// Name returns the model identifier reported to ADK.
func (m *ardSearchMockLLM) Name() string { return "ard-search-mock" }

// Capabilities returns the empty capability set for the offline mock model.
func (m *ardSearchMockLLM) Capabilities() model.Capabilities { return model.Capabilities{} }

// GenerateContent dispatches deterministic tool calls and markdown summaries
// matching the user's ARD demo prompt.
func (m *ardSearchMockLLM) GenerateContent(_ context.Context, req *model.LLMRequest, _ bool) iter.Seq2[*model.LLMResponse, error] {
	return func(yield func(*model.LLMResponse, error) bool) {
		turn := demo.ExtractTurnInfo(req)
		lower := strings.ToLower(turn.UserText)

		switch {
		case (strings.Contains(lower, "crawl") || strings.Contains(lower, "verify 3")) && !strings.Contains(lower, "search"):
			if !turn.HasTool("crawl_domains") {
				yield(demo.FunctionCallResponse("crawl_domains", nil), nil)
				return
			}
			res, _ := turn.LastTool("crawl_domains")
			var b strings.Builder
			b.WriteString("Crawled and verified **3 ARD v1.0 publisher domains**:\n")
			if ds, ok := res["domains"].([]any); ok {
				for _, raw := range ds {
					if d, ok := raw.(map[string]any); ok {
						fmt.Fprintf(&b, "- **%v** (`%v`, depth `%v`) — %v accepted, %v did:web verified\n", d["domain"], d["discovery_method"], d["depth_reached"], d["entry_count"], d["verified_count"])
					}
				}
			}
			b.WriteString("\nNext, try **Search \"espresso coffee\" (Federated)** or **Run Preflight & Conformance**.")
			yield(demo.TextResponse(b.String()), nil)

		case strings.Contains(lower, "preflight") || strings.Contains(lower, "conformance") || strings.Contains(lower, "validate"):
			if !turn.HasTool("preflight_domains") {
				yield(demo.FunctionCallResponse("preflight_domains", nil), nil)
				return
			}
			res, _ := turn.LastTool("preflight_domains")
			var b strings.Builder
			b.WriteString("Completed ARD v1.0 readiness preflight & §D.1/§D.2 conformance checks:\n")
			if ps, ok := res["preflights"].([]any); ok {
				for _, raw := range ps {
					if p, ok := raw.(map[string]any); ok {
						fmt.Fprintf(&b, "- **%v** — **%v/100** (Grade **%v**)\n", p["domain"], p["readiness_score"], p["grade"])
					}
				}
			}
			yield(demo.TextResponse(b.String()), nil)

		case strings.Contains(lower, "explore") || strings.Contains(lower, "facet") || strings.Contains(lower, "watch") || strings.Contains(lower, "diff"):
			if !turn.HasTool("explore_and_watch") {
				yield(demo.FunctionCallResponse("explore_and_watch", nil), nil)
				return
			}
			res, _ := turn.LastTool("explore_and_watch")
			yield(demo.TextResponse(fmt.Sprintf("Computed **%v Explore facet dimensions** and signed a **WatchEvent diff**.", res["facet_count"])), nil)

		case strings.Contains(lower, "status") || strings.Contains(lower, "state"):
			if !turn.HasTool("get_studio_state") {
				yield(demo.FunctionCallResponse("get_studio_state", nil), nil)
				return
			}
			res, _ := turn.LastTool("get_studio_state")
			yield(demo.TextResponse(fmt.Sprintf("Studio state: **%v public entries indexed**.", res["corpus_count"])), nil)

		default:
			if !turn.HasTool("search_registry") {
				yield(demo.FunctionCallResponse("search_registry", map[string]any{"query": extractSearchQuery(turn.UserText)}), nil)
				return
			}
			res, _ := turn.LastTool("search_registry")
			var b strings.Builder
			fmt.Fprintf(&b, "Hybrid RRF search for **`%v`** returned **%v result(s)**:\n", res["query"], res["total_found"])
			if list, ok := res["results"].([]any); ok {
				for _, raw := range list {
					if it, ok := raw.(map[string]any); ok {
						fmt.Fprintf(&b, "- **%v** `v%v` (score **%v**) — `%v`\n", it["display_name"], it["version"], it["score"], it["identifier"])
					}
				}
			}
			yield(demo.TextResponse(b.String()), nil)
		}
	}
}
