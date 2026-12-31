package main

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

// ToolTraceEntry records a single tool step executed during a chat turn.
type ToolTraceEntry struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

// ChatResponse is returned by both the native ADK HTTP endpoint and the
// in-browser WASM chat bridge.
type ChatResponse struct {
	Reply     string           `json:"reply"`
	ToolTrace []ToolTraceEntry `json:"tool_trace,omitempty"`
	State     StudioState      `json:"state"`
}

var quotedQueryRe = regexp.MustCompile(`"([^"]+)"`)

// extractSearchQuery extracts a quoted phrase or strips common command words so
// free-form search prompts route naturally to Search.
func extractSearchQuery(raw string) string {
	if m := quotedQueryRe.FindStringSubmatch(raw); len(m) == 2 && strings.TrimSpace(m[1]) != "" {
		return strings.TrimSpace(m[1])
	}
	lower := strings.ToLower(strings.TrimSpace(raw))
	for _, noise := range []string{"search for", "search", "find", "discover", "(federated)", "federated", "agents", "agent", "in ard"} {
		lower = strings.ReplaceAll(lower, noise, " ")
	}
	cleaned := strings.Join(strings.Fields(lower), " ")
	if cleaned == "" {
		return "espresso coffee"
	}
	return cleaned
}

// RunLocalChat routes user prompts deterministically against ARDSearchStudio
// with zero ADK/LLM network dependencies so the lean js/wasm build exercises
// all 5 discovery mechanisms, §4.5.1 anti-squatting, hybrid RRF search,
// federated §4.6 reconciliation, preflight scoring, Explore facets, and Watch diffs.
func RunLocalChat(ctx context.Context, studio *ARDSearchStudio, message string) (ChatResponse, error) {
	trimmed := strings.TrimSpace(message)
	lower := strings.ToLower(trimmed)
	var trace []ToolTraceEntry
	record := func(name string) {
		trace = append(trace, ToolTraceEntry{Name: name, Status: "done"})
	}

	switch {
	case (strings.Contains(lower, "crawl") || strings.Contains(lower, "verify 3")) && !strings.Contains(lower, "search"):
		doms, err := studio.CrawlAll(ctx)
		if err != nil {
			return ChatResponse{}, err
		}
		record("crawl_domains")
		var b strings.Builder
		b.WriteString("Crawled and verified **3 ARD v1.0 publisher domains**:\n")
		for _, d := range doms {
			fmt.Fprintf(&b, "- **%s** (`%s`, depth `%d`) — %d accepted, %d did:web verified", d.Domain, d.DiscoveryMethod, d.DepthReached, d.EntryCount, d.VerifiedCount)
			if len(d.RejectedURNs) > 0 {
				fmt.Fprintf(&b, ", **%d squatted rejected** (`%s`)", len(d.RejectedURNs), d.RejectedURNs[0])
			}
			b.WriteByte('\n')
		}
		b.WriteString("\nNext, try **Search \"espresso coffee\" (Federated)** or **Run Preflight & Conformance**.")
		return ChatResponse{Reply: b.String(), ToolTrace: trace, State: studio.Snapshot()}, nil

	case strings.Contains(lower, "preflight") || strings.Contains(lower, "conformance") || strings.Contains(lower, "validate"):
		views, err := studio.PreflightAll(ctx)
		if err != nil {
			return ChatResponse{}, err
		}
		record("preflight_domains")
		var b strings.Builder
		b.WriteString("Completed ARD v1.0 readiness preflight & §D.1/§D.2 conformance checks:\n")
		for _, v := range views {
			valid := "valid"
			if v.Conformance != nil && !v.Conformance.Valid {
				valid = "issues"
			}
			fmt.Fprintf(&b, "- **%s** — **%d/100** (Grade **%s**), conformance `%s`\n", v.Domain, v.ReadinessScore, v.Grade, valid)
		}
		b.WriteString("\nOpen the **Preflight & Trust** tab to inspect every probe and remediation step.")
		return ChatResponse{Reply: b.String(), ToolTrace: trace, State: studio.Snapshot()}, nil

	case strings.Contains(lower, "explore") || strings.Contains(lower, "facet") || strings.Contains(lower, "watch") || strings.Contains(lower, "diff"):
		facets, watch, err := studio.ExploreAndWatch(ctx)
		if err != nil {
			return ChatResponse{}, err
		}
		record("explore_and_watch")
		var b strings.Builder
		fmt.Fprintf(&b, "Computed **%d Explore facet dimensions**", len(facets))
		if watch != nil {
			fmt.Fprintf(&b, " and signed a **WatchEvent diff** for `%s` (`%s` → `%s`, events: `%s`, HMAC verified: `%v`).", watch.Identifier, watch.PrevVersion, watch.NextVersion, strings.Join(watch.EventTypes, ", "), watch.HMACVerified)
		}
		b.WriteString("\nCheck **Search & Facets** and **Preflight & Trust** for the full breakdown.")
		return ChatResponse{Reply: b.String(), ToolTrace: trace, State: studio.Snapshot()}, nil

	case strings.Contains(lower, "status") || strings.Contains(lower, "state"):
		snap := studio.Snapshot()
		record("get_studio_state")
		crawled := 0
		for _, d := range snap.Domains {
			if d.Crawled {
				crawled++
			}
		}
		return ChatResponse{
			Reply:     fmt.Sprintf("Studio state: **%d/3 domains crawled**, **%d public entries indexed**, federation=`%s`, hybrid=`%v`, cap=`%s`.", crawled, snap.CorpusCount, snap.Policy.Federation, snap.Policy.HybridPrivate, snap.Policy.MaxSpendText),
			ToolTrace: trace,
			State:     snap,
		}, nil

	default:
		q := extractSearchQuery(trimmed)
		view, err := studio.Search(ctx, q)
		if err != nil {
			return ChatResponse{}, err
		}
		record("search_registry")
		var b strings.Builder
		fmt.Fprintf(&b, "Hybrid RRF search for **`%s`** returned **%d result(s)** (`federation=%s`, `hybrid=%v`):\n", view.Query, view.TotalFound, view.Federation, view.Hybrid)
		for _, r := range view.Results {
			tag := "public"
			if r.IsPrivate {
				tag = "private"
			} else if r.IsFederated {
				tag = "federated"
			}
			fmt.Fprintf(&b, "- **%s** `v%s` (score **%d**, `%s`) — `%s`\n", r.DisplayName, r.Version, r.Score, tag, r.Identifier)
		}
		if len(view.Referrals) > 0 {
			fmt.Fprintf(&b, "\nIncluded **%d peer referral(s)** (`%s`).", len(view.Referrals), view.Referrals[0].URL)
		}
		return ChatResponse{Reply: b.String(), ToolTrace: trace, State: studio.Snapshot()}, nil
	}
}
