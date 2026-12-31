package ard

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultSearchPageSize  = 10
	DefaultListPageSize    = 20
	MaxRegistryPageSize    = 100
	DefaultRelevanceCutoff = 10 // 0..100 scale, shared between Search and Explore (§5.3.3)
)

// RegistryError matches the OpenAPI 3.1.0 Error envelope (Appendix B).
type RegistryError struct {
	ErrorCode string `json:"errorCode"`
	Message   string `json:"message"`
}

func (e *RegistryError) Error() string {
	return fmt.Sprintf("%s: %s", e.ErrorCode, e.Message)
}

func newRegistryError(code, msg string) *RegistryError {
	return &RegistryError{ErrorCode: code, Message: msg}
}

// QueryModel matches ARD §5.3.1 QueryModel shared by POST /search and POST /explore.
type QueryModel struct {
	Context any            `json:"@context,omitempty"`
	Text    string         `json:"text,omitempty"`
	Filter  map[string]any `json:"filter,omitempty"`
}

// SearchRequest matches OpenAPI POST /search request schema (§5.3.2).
type SearchRequest struct {
	Query      QueryModel `json:"query"`
	Federation string     `json:"federation,omitempty"` // auto | referrals | none
	PageSize   int        `json:"pageSize,omitempty"`
	PageToken  string     `json:"pageToken,omitempty"`
}

// SearchResultItem wraps an ARD Entry with semantic relevance score (0-100) and source URI.
type SearchResultItem struct {
	Entry  Entry
	Score  int
	Source string
}

// MarshalJSON flattens Entry fields with `score` and `source` per ard.openapi.yaml.
func (r SearchResultItem) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, 18)
	raw, err := MarshalCanonical(r.Entry)
	if err != nil {
		return nil, err
	}
	if err := jsonUnmarshalMap(raw, &m); err != nil {
		return nil, err
	}
	m["score"] = r.Score
	m["source"] = r.Source
	return MarshalCanonical(m)
}

// RegistryReferral matches OpenAPI RegistryReferral (§5.3, §5.4).
// Note: URL MUST be the complete search endpoint (do NOT append /search).
type RegistryReferral struct {
	Identifier  string `json:"identifier"`
	DisplayName string `json:"displayName"`
	Type        string `json:"type"`
	URL         string `json:"url"`
}

// SearchResponse matches OpenAPI POST /search response schema.
type SearchResponse struct {
	Results   []SearchResultItem `json:"results"`
	Referrals []RegistryReferral `json:"referrals,omitempty"`
	PageToken string             `json:"pageToken,omitempty"`
}

// FacetRequest specifies a single facet dimension in POST /explore.
type FacetRequest struct {
	Field    string `json:"field"`
	Limit    int    `json:"limit,omitempty"`
	MinCount int    `json:"minCount,omitempty"`
}

// ExploreResultType specifies the requested Explore aggregation shape.
type ExploreResultType struct {
	Facets []FacetRequest `json:"facets"`
}

// ExploreRequest matches OpenAPI POST /explore request schema (§5.3.3).
type ExploreRequest struct {
	Query      QueryModel        `json:"query,omitempty"`
	ResultType ExploreResultType `json:"resultType"`
}

// FacetBucket reports one aggregation value and count.
type FacetBucket struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// FacetResult reports buckets and overflow count for a facet field.
type FacetResult struct {
	Buckets    []FacetBucket `json:"buckets"`
	OtherCount int           `json:"otherCount,omitempty"`
}

// ExploreResponse matches OpenAPI POST /explore response schema.
type ExploreResponse struct {
	ResultType string                 `json:"resultType"`
	Facets     map[string]FacetResult `json:"facets"`
}

// ListAgentsParams matches OpenAPI GET /agents query parameters (§5.3.4).
type ListAgentsParams struct {
	Filter    string
	OrderBy   string
	PageSize  int
	PageToken string
}

// ListResponse matches OpenAPI GET /agents response schema.
type ListResponse struct {
	Items     []Entry `json:"items"`
	Total     int     `json:"total"`
	PageToken string  `json:"pageToken,omitempty"`
}

// IndexedEntry couples an ARD Entry with its stored embedding and creation timestamp.
type IndexedEntry struct {
	Entry     Entry
	Embedding []float32
	CreatedAt time.Time
}

// RegistryService executes hybrid RRF search, §4.6 version collapsing, faceted
// exploration, and deterministic EBNF listing over indexed ARD entries.
type RegistryService struct {
	SourceURI        string
	Embedder         Embedder
	RelevanceCutoff  int
	Referrals        []RegistryReferral
	Peers            []FederatedPeer
	FederationClient FederationClient
	Traceparent      string
	DefaultContext   map[string]string
}

func (rs *RegistryService) effectiveContext(queryCtx any) any {
	if len(rs.DefaultContext) == 0 {
		return queryCtx
	}
	if queryCtx == nil {
		return rs.DefaultContext
	}
	return []any{rs.DefaultContext, queryCtx}
}

func (rs *RegistryService) cutoff() int {
	if rs.RelevanceCutoff > 0 {
		return rs.RelevanceCutoff
	}
	return DefaultRelevanceCutoff
}

func (rs *RegistryService) embedder() Embedder {
	if rs.Embedder != nil {
		return rs.Embedder
	}
	return &LocalHashEmbedder{}
}

func hasVersionFilter(filter map[string]any, queryCtx any) bool {
	if len(filter) == 0 {
		return false
	}
	qCtx := resolveContextMap(queryCtx)
	wantIRI := DefaultNamespaceIRI + "version"
	for k := range filter {
		if strings.HasPrefix(k, "$") {
			continue
		}
		if resolveTermIRI(k, qCtx) == wantIRI {
			return true
		}
	}
	return false
}

type scoredEntry struct {
	entry Entry
	score int
}

func (rs *RegistryService) rankHybrid(ctx context.Context, queryText string, entries []IndexedEntry) ([]scoredEntry, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	qTokens := TokenizeSearchText(queryText)
	qLower := strings.ToLower(strings.TrimSpace(queryText))
	qVec, err := rs.embedder().Embed(ctx, queryText)
	if err != nil {
		// Fall back gracefully to local hash embedding on transient embedder errors.
		qVec = ComputeLocalEmbedding(queryText)
	}

	type rawScores struct {
		idx int
		lex float64
		vec float64
	}
	scored := make([]rawScores, len(entries))
	for i, item := range entries {
		lex := computeLexicalScore(item.Entry, qLower, qTokens)
		emb := item.Embedding
		if len(emb) == 0 {
			emb = ComputeLocalEmbedding(EntrySearchText(item.Entry))
		}
		vec := CosineSimilarity(qVec, emb)
		if vec < 0 {
			vec = 0
		}
		scored[i] = rawScores{idx: i, lex: lex, vec: vec}
	}

	// Build lexical and vector ranks for Reciprocal Rank Fusion (k=60).
	lexOrder := slices.Clone(scored)
	slices.SortFunc(lexOrder, func(a, b rawScores) int {
		if c := cmp.Compare(b.lex, a.lex); c != 0 {
			return c
		}
		return cmp.Compare(entries[a.idx].Entry.Identifier, entries[b.idx].Entry.Identifier)
	})
	vecOrder := slices.Clone(scored)
	slices.SortFunc(vecOrder, func(a, b rawScores) int {
		if c := cmp.Compare(b.vec, a.vec); c != 0 {
			return c
		}
		return cmp.Compare(entries[a.idx].Entry.Identifier, entries[b.idx].Entry.Identifier)
	})

	const rrfK = 60.0
	lexRank := make([]int, len(entries))
	vecRank := make([]int, len(entries))
	for r, s := range lexOrder {
		lexRank[s.idx] = r + 1
	}
	for r, s := range vecOrder {
		vecRank[s.idx] = r + 1
	}

	maxRRF := 2.0 / (rrfK + 1.0)
	cutoff := rs.cutoff()
	out := make([]scoredEntry, 0, len(entries))
	for i, s := range scored {
		// Combine signal strength (0..1) with normalized RRF (0..1) so low-signal
		// unrelated documents reliably fall below the relevance cutoff.
		rrfNorm := ((1.0 / (rrfK + float64(lexRank[i]))) + (1.0 / (rrfK + float64(vecRank[i])))) / maxRRF
		lexNorm := math.Min(1.0, s.lex/4.0)
		combined := 0.55*math.Max(lexNorm, s.vec) + 0.45*rrfNorm*(0.35+0.65*math.Max(lexNorm, s.vec))
		score := int(math.Round(math.Min(100.0, math.Max(0.0, combined*100.0))))
		if s.lex == 0 && s.vec < 0.08 {
			score = 0
		}
		if score < cutoff {
			continue
		}
		out = append(out, scoredEntry{
			entry: entries[i].Entry,
			score: score,
		})
	}

	slices.SortFunc(out, func(a, b scoredEntry) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		if c := cmp.Compare(a.entry.Identifier, b.entry.Identifier); c != 0 {
			return c
		}
		return cmp.Compare(a.entry.Version, b.entry.Version)
	})
	return out, nil
}

func computeLexicalScore(e Entry, qLower string, qTokens []string) float64 {
	if len(qTokens) == 0 && qLower == "" {
		return 0
	}
	nameLow := strings.ToLower(e.DisplayName)
	descLow := strings.ToLower(e.Description)
	queriesLow := strings.ToLower(strings.Join(e.RepresentativeQueries, " "))
	tagsLow := strings.ToLower(strings.Join(e.Tags, " "))
	capsLow := strings.ToLower(strings.Join(e.Capabilities, " "))

	var score float64
	if qLower != "" {
		if strings.Contains(nameLow, qLower) {
			score += 3.0
		}
		if strings.Contains(queriesLow, qLower) {
			score += 3.0
		}
		if strings.Contains(descLow, qLower) {
			score += 1.5
		}
	}
	if len(qTokens) == 0 {
		return score
	}
	var tokenHits float64
	for _, tok := range qTokens {
		switch {
		case strings.Contains(nameLow, tok):
			tokenHits += 1.4
		case strings.Contains(queriesLow, tok):
			tokenHits += 1.3
		case strings.Contains(tagsLow, tok):
			tokenHits += 1.1
		case strings.Contains(descLow, tok):
			tokenHits += 0.9
		case strings.Contains(capsLow, tok):
			tokenHits += 0.8
		}
	}
	score += (tokenHits / float64(len(qTokens))) * 2.8
	return score
}

// Search executes POST /search against corpus.
func (rs *RegistryService) Search(ctx context.Context, req SearchRequest, corpus []IndexedEntry) (*SearchResponse, *RegistryError) {
	text := strings.TrimSpace(req.Query.Text)
	if text == "" {
		return nil, newRegistryError("INVALID_ARGUMENT", "query.text is required for POST /search")
	}
	if err := ValidateFilter(req.Query.Filter); err != nil {
		return nil, err
	}
	fed := strings.ToLower(strings.TrimSpace(req.Federation))
	if fed == "" {
		fed = "auto"
	}
	if fed != "auto" && fed != "referrals" && fed != "none" {
		return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("invalid federation mode %q (must be auto, referrals, or none)", req.Federation))
	}

	pageSize := req.PageSize
	if pageSize <= 0 {
		pageSize = DefaultSearchPageSize
	}
	if pageSize > MaxRegistryPageSize {
		pageSize = MaxRegistryPageSize
	}
	offset, ok := decodePageToken(req.PageToken)
	if !ok {
		return nil, newRegistryError("INVALID_ARGUMENT", "invalid pageToken")
	}

	effCtx := rs.effectiveContext(req.Query.Context)
	filtered, rErr := filterIndexedEntriesWithFallback(corpus, req.Query.Filter, effCtx, rs.DefaultContext)
	if rErr != nil {
		return nil, rErr
	}
	if !hasVersionFilter(req.Query.Filter, effCtx) {
		filtered = collapseIndexedToLatest(filtered)
	}

	ranked, err := rs.rankHybrid(ctx, text, filtered)
	if err != nil {
		return nil, newRegistryError("INTERNAL_ERROR", err.Error())
	}

	items := make([]SearchResultItem, 0, len(ranked))
	for _, s := range ranked {
		items = append(items, SearchResultItem{
			Entry:  s.entry,
			Score:  s.score,
			Source: rs.SourceURI,
		})
	}

	var refs []RegistryReferral
	if (fed == "referrals" || fed == "auto") && len(rs.Referrals) > 0 {
		refs = slices.Clone(rs.Referrals)
	}
	if fed == "auto" && rs.FederationClient != nil && len(rs.Peers) > 0 {
		peerItems, peerRefs := rs.FederationClient.SearchPeers(ctx, req, rs.Peers, rs.Traceparent)
		if len(peerItems) > 0 {
			items = ReconcileFederatedResults(items, peerItems, hasVersionFilter(req.Query.Filter, effCtx))
		}
		if len(peerRefs) > 0 {
			seenRef := make(map[string]struct{}, len(refs))
			for _, r := range refs {
				seenRef[r.URL] = struct{}{}
			}
			for _, pr := range peerRefs {
				if _, exists := seenRef[pr.URL]; !exists {
					seenRef[pr.URL] = struct{}{}
					refs = append(refs, pr)
				}
			}
		}
	}

	start := min(offset, len(items))
	end := min(start+pageSize, len(items))
	results := slices.Clone(items[start:end])
	if results == nil {
		results = make([]SearchResultItem, 0)
	}
	var nextToken string
	if end < len(items) {
		nextToken = encodePageToken(end)
	}
	return &SearchResponse{
		Results:   results,
		Referrals: refs,
		PageToken: nextToken,
	}, nil
}

// Explore executes local-only POST /explore facet aggregations (§5.3.3).
func (rs *RegistryService) Explore(ctx context.Context, req ExploreRequest, corpus []IndexedEntry) (*ExploreResponse, *RegistryError) {
	if len(req.ResultType.Facets) == 0 {
		return nil, newRegistryError("INVALID_ARGUMENT", "resultType.facets must contain at least one facet")
	}
	if err := ValidateFilter(req.Query.Filter); err != nil {
		return nil, err
	}
	for _, f := range req.ResultType.Facets {
		if strings.TrimSpace(f.Field) == "" {
			return nil, newRegistryError("INVALID_ARGUMENT", "facet field must not be empty")
		}
		if strings.HasPrefix(f.Field, "$") {
			if _, err := parseFilterPath(f.Field); err != nil {
				return nil, err
			}
		}
	}

	effCtx := rs.effectiveContext(req.Query.Context)
	filtered, rErr := filterIndexedEntriesWithFallback(corpus, req.Query.Filter, effCtx, rs.DefaultContext)
	if rErr != nil {
		return nil, rErr
	}
	if !hasVersionFilter(req.Query.Filter, effCtx) {
		filtered = collapseIndexedToLatest(filtered)
	}

	var matched []Entry
	if text := strings.TrimSpace(req.Query.Text); text != "" {
		ranked, err := rs.rankHybrid(ctx, text, filtered)
		if err != nil {
			return nil, newRegistryError("INTERNAL_ERROR", err.Error())
		}
		matched = make([]Entry, len(ranked))
		for i, r := range ranked {
			matched[i] = r.entry
		}
	} else {
		matched = make([]Entry, len(filtered))
		for i, item := range filtered {
			matched[i] = item.Entry
		}
	}

	facetsOut := make(map[string]FacetResult, len(req.ResultType.Facets))
	for _, f := range req.ResultType.Facets {
		counts := make(map[string]int)
		for _, e := range matched {
			vals, err := ExtractFacetValuesWithFallback(e, f.Field, effCtx, rs.DefaultContext)
			if err != nil {
				return nil, err
			}
			for _, v := range vals {
				counts[v]++
			}
		}
		buckets := make([]FacetBucket, 0, len(counts))
		for val, cnt := range counts {
			if f.MinCount > 0 && cnt < f.MinCount {
				continue
			}
			buckets = append(buckets, FacetBucket{Value: val, Count: cnt})
		}
		slices.SortFunc(buckets, func(a, b FacetBucket) int {
			if c := cmp.Compare(b.Count, a.Count); c != 0 {
				return c
			}
			return cmp.Compare(a.Value, b.Value)
		})
		limit := f.Limit
		if limit <= 0 {
			limit = 20
		}
		otherCount := 0
		if len(buckets) > limit {
			for _, b := range buckets[limit:] {
				otherCount += b.Count
			}
			buckets = buckets[:limit]
		}
		facetsOut[f.Field] = FacetResult{
			Buckets:    buckets,
			OtherCount: otherCount,
		}
	}
	return &ExploreResponse{
		ResultType: "facets",
		Facets:     facetsOut,
	}, nil
}

// ListAgents executes GET /agents deterministically, returning all versions (§5.3.4).
func (rs *RegistryService) ListAgents(params ListAgentsParams, corpus []IndexedEntry) (*ListResponse, *RegistryError) {
	clauses, err := ParseEBNFFilter(params.Filter)
	if err != nil {
		return nil, err
	}
	pageSize := params.PageSize
	if pageSize <= 0 {
		pageSize = DefaultListPageSize
	}
	if pageSize > MaxRegistryPageSize {
		pageSize = MaxRegistryPageSize
	}
	offset, ok := decodePageToken(params.PageToken)
	if !ok {
		return nil, newRegistryError("INVALID_ARGUMENT", "invalid pageToken")
	}

	matched := make([]Entry, 0, len(corpus))
	for _, item := range corpus {
		if matchesEBNFClauses(item.Entry, item.CreatedAt, clauses) {
			matched = append(matched, item.Entry)
		}
	}

	sortField := "identifier"
	desc := false
	if ob := strings.TrimSpace(params.OrderBy); ob != "" {
		fields := strings.Fields(ob)
		sortField = strings.ToLower(fields[0])
		if len(fields) > 1 && strings.EqualFold(fields[1], "desc") {
			desc = true
		}
	}
	slices.SortFunc(matched, func(a, b Entry) int {
		var c int
		switch sortField {
		case "displayname", "name":
			c = cmp.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName))
		case "updatedat", "updated_at":
			c = cmp.Compare(a.UpdatedAt, b.UpdatedAt)
		case "type":
			c = cmp.Compare(a.Type, b.Type)
		case "version":
			c = cmp.Compare(a.Version, b.Version)
		default:
			c = cmp.Compare(a.Identifier, b.Identifier)
		}
		if c == 0 {
			c = cmp.Compare(a.Identifier, b.Identifier)
		}
		if c == 0 {
			c = cmp.Compare(a.Version, b.Version)
		}
		if desc {
			return -c
		}
		return c
	})

	total := len(matched)
	start := min(offset, total)
	end := min(start+pageSize, total)
	items := slices.Clone(matched[start:end])
	if items == nil {
		items = make([]Entry, 0)
	}
	var nextToken string
	if end < total {
		nextToken = encodePageToken(end)
	}
	return &ListResponse{
		Items:     items,
		Total:     total,
		PageToken: nextToken,
	}, nil
}

func filterIndexedEntries(corpus []IndexedEntry, filter map[string]any, queryCtx any) ([]IndexedEntry, *RegistryError) {
	return filterIndexedEntriesWithFallback(corpus, filter, queryCtx, nil)
}

func filterIndexedEntriesWithFallback(corpus []IndexedEntry, filter map[string]any, queryCtx any, defaultCtx map[string]string) ([]IndexedEntry, *RegistryError) {
	if len(filter) == 0 {
		return slices.Clone(corpus), nil
	}
	out := make([]IndexedEntry, 0, len(corpus))
	for _, item := range corpus {
		ok, err := MatchesFilterWithFallback(item.Entry, filter, queryCtx, defaultCtx)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, item)
		}
	}
	return out, nil
}

func collapseIndexedToLatest(items []IndexedEntry) []IndexedEntry {
	if len(items) <= 1 {
		return items
	}
	byID := make(map[string][]IndexedEntry, len(items))
	order := make([]string, 0, len(items))
	for _, item := range items {
		if _, exists := byID[item.Entry.Identifier]; !exists {
			order = append(order, item.Entry.Identifier)
		}
		byID[item.Entry.Identifier] = append(byID[item.Entry.Identifier], item)
	}
	out := make([]IndexedEntry, 0, len(order))
	for _, id := range order {
		group := byID[id]
		if len(group) == 1 {
			out = append(out, group[0])
			continue
		}
		cands := make([]struct {
			Version   string
			UpdatedAt string
		}, len(group))
		for i, g := range group {
			cands[i].Version = g.Entry.Version
			cands[i].UpdatedAt = g.Entry.UpdatedAt
		}
		out = append(out, group[LatestVersionKey(cands)])
	}
	return out
}

func encodePageToken(offset int) string {
	return base64.RawURLEncoding.EncodeToString([]byte("off:" + strconv.Itoa(offset)))
}

func decodePageToken(tok string) (int, bool) {
	s := strings.TrimSpace(tok)
	if s == "" {
		return 0, true
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return 0, false
	}
	numStr, ok := strings.CutPrefix(string(raw), "off:")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(numStr)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func jsonUnmarshalMap(raw []byte, dst *map[string]any) error {
	return json.Unmarshal(raw, dst)
}
