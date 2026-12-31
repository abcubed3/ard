package main

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/abcubed3/ard/samples/internal/demo"
)

func TestARDSearchStudioCrawlAndAntiSquatting(t *testing.T) {
	t.Parallel()
	studio, err := NewARDSearchStudio(demo.NewEventBus(64))
	if err != nil {
		t.Fatalf("NewARDSearchStudio: %v", err)
	}
	doms, err := studio.CrawlAll(context.Background())
	if err != nil {
		t.Fatalf("CrawlAll: %v", err)
	}
	if len(doms) != 3 {
		t.Fatalf("expected 3 domains, got %d", len(doms))
	}

	byDomain := make(map[string]DomainInfo, len(doms))
	for _, d := range doms {
		byDomain[d.Domain] = d
		if !d.Crawled || d.VerifiedCount == 0 {
			t.Fatalf("domain %s expected crawled & did:web verified: %+v", d.Domain, d)
		}
	}
	if byDomain["veloce.example"].DiscoveryMethod != "link_header" {
		t.Fatalf("veloce discovery = %q, want link_header", byDomain["veloce.example"].DiscoveryMethod)
	}
	if byDomain["apex-tools.example"].DiscoveryMethod != "well_known_ai_catalog" || byDomain["apex-tools.example"].DepthReached != 1 {
		t.Fatalf("apex unexpected crawl state: %+v", byDomain["apex-tools.example"])
	}
	if !slices.Contains(byDomain["apex-tools.example"].RejectedURNs, "urn:air:rival-corp.example:fake/hijack:agent") {
		t.Fatalf("expected squatted URN rejected on apex-tools.example, got %v", byDomain["apex-tools.example"].RejectedURNs)
	}
	if byDomain["atlas-data.example"].DiscoveryMethod != "robots_agentmap" {
		t.Fatalf("atlas discovery = %q, want robots_agentmap", byDomain["atlas-data.example"].DiscoveryMethod)
	}
}

func TestARDSearchStudioSearchFederationAndPolicy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	studio, err := NewARDSearchStudio(demo.NewEventBus(64))
	if err != nil {
		t.Fatalf("NewARDSearchStudio: %v", err)
	}

	// Default: hybrid=true, federation=auto -> private ERP + peer v2.1.0 reconciliation.
	view, err := studio.Search(ctx, "espresso coffee")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if view.LastPeerFed != "none" {
		t.Fatalf("outbound peer federation = %q, want none (loop guard)", view.LastPeerFed)
	}
	if view.LastPeerTP != defaultTraceparent {
		t.Fatalf("peer traceparent = %q, want %q", view.LastPeerTP, defaultTraceparent)
	}

	foundPrivate := false
	foundVeloce210 := false
	for _, r := range view.Results {
		if r.Identifier == "urn:air:internal.org.example:procurement/coffee-erp:mcp" && r.IsPrivate {
			foundPrivate = true
		}
		if r.Identifier == "urn:air:veloce.example:commerce/espresso:agent" && r.Version == "2.1.0" {
			foundVeloce210 = true
		}
	}
	if !foundPrivate {
		t.Fatalf("expected private ERP coffee entry in hybrid results: %+v", view.Results)
	}
	if !foundVeloce210 {
		t.Fatalf("expected §4.6 federated reconciliation to promote veloce v2.1.0: %+v", view.Results)
	}

	// Tighten policy: SOC2 required, low spend cap ($20), hybrid=false, referrals mode.
	soc2 := true
	hybrid := false
	lowCap := int64(2000)
	studio.UpdatePolicy(PolicyPatch{
		Federation:    "referrals",
		RequireSOC2:   &soc2,
		HybridPrivate: &hybrid,
		MaxSpendCents: &lowCap,
	})
	tightView, err := studio.Search(ctx, "coffee")
	if err != nil {
		t.Fatalf("tight Search: %v", err)
	}
	if len(tightView.Referrals) == 0 {
		t.Fatalf("expected referrals in referrals mode")
	}
	for _, r := range tightView.Results {
		if r.IsPrivate {
			t.Fatalf("private entry should be excluded when hybrid=false")
		}
		if !slices.Contains(r.Attestations, "SOC2-Type2") {
			t.Fatalf("expected only SOC2-Type2 entries, got %+v", r)
		}
	}
}

func TestARDSearchStudioPreflightExploreWatchAndLocalChat(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	studio, err := NewARDSearchStudio(demo.NewEventBus(64))
	if err != nil {
		t.Fatalf("NewARDSearchStudio: %v", err)
	}

	pre, err := studio.PreflightAll(ctx)
	if err != nil {
		t.Fatalf("PreflightAll: %v", err)
	}
	if len(pre) != 3 {
		t.Fatalf("expected 3 preflight reports, got %d", len(pre))
	}
	if pre[0].ReadinessScore <= 0 || pre[0].Grade == "" {
		t.Fatalf("expected non-zero readiness score and grade: %+v", pre[0])
	}

	facets, watch, err := studio.ExploreAndWatch(ctx)
	if err != nil {
		t.Fatalf("ExploreAndWatch: %v", err)
	}
	if len(facets) < 2 {
		t.Fatalf("expected multiple facet dimensions, got %+v", facets)
	}
	if watch == nil || !watch.HMACVerified || !watch.JWSSigned {
		t.Fatalf("expected signed & HMAC-verified WatchEvent, got %+v", watch)
	}
	if watch.PrevVersion != "2.0.0" || watch.NextVersion != "2.2.0" {
		t.Fatalf("unexpected watch version diff: %s -> %s", watch.PrevVersion, watch.NextVersion)
	}

	chatResp, err := RunLocalChat(ctx, studio, "Crawl & Verify 3 Domains")
	if err != nil {
		t.Fatalf("RunLocalChat crawl: %v", err)
	}
	if !strings.Contains(chatResp.Reply, "veloce.example") || len(chatResp.ToolTrace) != 1 {
		t.Fatalf("unexpected crawl chat response: %+v", chatResp)
	}

	statusResp, err := RunLocalChat(ctx, studio, "status")
	if err != nil {
		t.Fatalf("RunLocalChat status: %v", err)
	}
	if !strings.Contains(statusResp.Reply, "domains crawled") {
		t.Fatalf("unexpected status chat response: %+v", statusResp)
	}
}
