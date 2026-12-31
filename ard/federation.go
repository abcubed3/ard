package ard

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// MaxPeerTimeout is the upper bound for a single federated peer search (§5.5).
	MaxPeerTimeout = 1500 * time.Millisecond
)

var w3cTraceparentPattern = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)

// FederatedPeer configures one upstream ARD v1.0 registry peer.
type FederatedPeer struct {
	Identifier  string
	DisplayName string
	SearchURL   string
	TimeoutMs   int64
	Enabled     bool
}

// FederationClient fans out ARD search requests to peer registries.
type FederationClient interface {
	SearchPeers(ctx context.Context, req SearchRequest, peers []FederatedPeer, traceparent string) ([]SearchResultItem, []RegistryReferral)
}

type peerBreakerState struct {
	failures  int
	openUntil time.Time
}

// HTTPFederationClient implements bounded, circuit-broken concurrent ARD §5.4/§5.5
// peer search fan-out with strict W3C traceparent sanitization.
type HTTPFederationClient struct {
	client        *http.Client
	allowLoopback bool
	allowPrivate  bool
	threshold     int
	cooldown      time.Duration
	now           func() time.Time

	mu       sync.Mutex
	breakers map[string]*peerBreakerState
}

// FederationClientOptions configures HTTPFederationClient.
type FederationClientOptions struct {
	HTTPClient    *http.Client
	AllowLoopback bool
	AllowPrivate  bool
	Threshold     int
	Cooldown      time.Duration
	Now           func() time.Time
}

// NewHTTPFederationClient constructs an SSRF-safe federated peer client.
func NewHTTPFederationClient(opts FederationClientOptions) *HTTPFederationClient {
	client := opts.HTTPClient
	if client == nil {
		client = NewSafeHTTPClient(MaxPeerTimeout, opts.AllowLoopback, opts.AllowPrivate)
	}
	threshold := opts.Threshold
	if threshold <= 0 {
		threshold = 3
	}
	cooldown := opts.Cooldown
	if cooldown <= 0 {
		cooldown = 60 * time.Second
	}
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &HTTPFederationClient{
		client:        client,
		allowLoopback: opts.AllowLoopback,
		allowPrivate:  opts.AllowPrivate,
		threshold:     threshold,
		cooldown:      cooldown,
		now:           now,
		breakers:      make(map[string]*peerBreakerState),
	}
}

func (fc *HTTPFederationClient) allowPeer(peerURL string) bool {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	st := fc.breakers[peerURL]
	if st == nil {
		return true
	}
	if !st.openUntil.IsZero() && fc.now().Before(st.openUntil) {
		return false
	}
	return true
}

func (fc *HTTPFederationClient) recordSuccess(peerURL string) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	delete(fc.breakers, peerURL)
}

func (fc *HTTPFederationClient) recordFailure(peerURL string) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	st := fc.breakers[peerURL]
	if st == nil {
		st = &peerBreakerState{}
		fc.breakers[peerURL] = st
	}
	st.failures++
	if st.failures >= fc.threshold {
		st.openUntil = fc.now().Add(fc.cooldown)
	}
}

// SearchPeers concurrently queries all enabled peers with federation="none",
// forwarding ONLY a validated W3C traceparent header (stripping tracestate,
// baggage, Authorization, cookies, and caller metadata per ARD §5.5).
func (fc *HTTPFederationClient) SearchPeers(ctx context.Context, req SearchRequest, peers []FederatedPeer, traceparent string) ([]SearchResultItem, []RegistryReferral) {
	sanitizedTP := strings.ToLower(strings.TrimSpace(traceparent))
	if !w3cTraceparentPattern.MatchString(sanitizedTP) {
		sanitizedTP = ""
	}
	outboundReq := SearchRequest{
		Query:      req.Query,
		Federation: "none", // Prevent transitive fan-out loops.
		PageSize:   req.PageSize,
	}
	if outboundReq.PageSize <= 0 {
		outboundReq.PageSize = DefaultSearchPageSize
	}
	if outboundReq.PageSize > MaxRegistryPageSize {
		outboundReq.PageSize = MaxRegistryPageSize
	}
	bodyBytes, err := json.Marshal(outboundReq)
	if err != nil {
		return nil, nil
	}

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		collected []SearchResultItem
		referrals []RegistryReferral
	)

	for _, peer := range peers {
		if !peer.Enabled || strings.TrimSpace(peer.SearchURL) == "" {
			continue
		}
		if _, err := ValidateEndpointURL(peer.SearchURL, fc.allowLoopback, fc.allowPrivate); err != nil {
			continue
		}
		if !fc.allowPeer(peer.SearchURL) {
			mu.Lock()
			referrals = append(referrals, RegistryReferral{
				Identifier:  peer.Identifier,
				DisplayName: peer.DisplayName,
				Type:        MediaTypeAIRegistry,
				URL:         peer.SearchURL,
			})
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func(p FederatedPeer) {
			defer wg.Done()
			timeout := MaxPeerTimeout
			if p.TimeoutMs > 0 {
				t := time.Duration(p.TimeoutMs) * time.Millisecond
				if t < timeout {
					timeout = t
				}
			}
			pCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			httpReq, reqErr := http.NewRequestWithContext(pCtx, http.MethodPost, p.SearchURL, bytes.NewReader(bodyBytes))
			if reqErr != nil {
				fc.recordFailure(p.SearchURL)
				return
			}
			httpReq.Header.Set("Content-Type", "application/json")
			httpReq.Header.Set("Accept", "application/json")
			httpReq.Header.Set("User-Agent", "Buyrail-ARD-Registry/1.0")
			// §5.5: forward ONLY validated traceparent; never tracestate/cookies/auth.
			if sanitizedTP != "" {
				httpReq.Header.Set("traceparent", sanitizedTP)
			}

			resp, doErr := fc.client.Do(httpReq)
			if doErr != nil {
				fc.recordFailure(p.SearchURL)
				mu.Lock()
				referrals = append(referrals, RegistryReferral{
					Identifier:  p.Identifier,
					DisplayName: p.DisplayName,
					Type:        MediaTypeAIRegistry,
					URL:         p.SearchURL,
				})
				mu.Unlock()
				return
			}
			defer func() { _ = resp.Body.Close() }()

			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				fc.recordFailure(p.SearchURL)
				mu.Lock()
				referrals = append(referrals, RegistryReferral{
					Identifier:  p.Identifier,
					DisplayName: p.DisplayName,
					Type:        MediaTypeAIRegistry,
					URL:         p.SearchURL,
				})
				mu.Unlock()
				return
			}
			raw, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxManifestBytes))
			if readErr != nil {
				fc.recordFailure(p.SearchURL)
				return
			}
			var decoded struct {
				Results []json.RawMessage `json:"results"`
			}
			if unmErr := json.Unmarshal(raw, &decoded); unmErr != nil {
				fc.recordFailure(p.SearchURL)
				return
			}
			fc.recordSuccess(p.SearchURL)

			peerItems := make([]SearchResultItem, 0, len(decoded.Results))
			for _, itemRaw := range decoded.Results {
				var e Entry
				if err := json.Unmarshal(itemRaw, &e); err != nil || e.Identifier == "" {
					continue
				}
				var meta struct {
					Score  int    `json:"score"`
					Source string `json:"source"`
				}
				_ = json.Unmarshal(itemRaw, &meta)
				src := strings.TrimSpace(meta.Source)
				if src == "" {
					src = p.SearchURL
				}
				peerItems = append(peerItems, SearchResultItem{
					Entry:  e,
					Score:  meta.Score,
					Source: src,
				})
			}
			mu.Lock()
			collected = append(collected, peerItems...)
			referrals = append(referrals, RegistryReferral{
				Identifier:  p.Identifier,
				DisplayName: p.DisplayName,
				Type:        MediaTypeAIRegistry,
				URL:         p.SearchURL,
			})
			mu.Unlock()
		}(peer)
	}
	wg.Wait()
	return collected, referrals
}

// ReconcileFederatedResults merges local and upstream peer results using ARD
// §4.6 cross-registry version reconciliation.
//   - When versionFiltered is false: collapses each identifier to its latest
//     version (SemVer 2.0.0 -> updatedAt -> lexicographical). Same-version ties
//     keep the higher-score (or local) item and merge unique TrustManifests.
//   - When versionFiltered is true: deduplicates by (identifier, version).
func ReconcileFederatedResults(localItems, peerItems []SearchResultItem, versionFiltered bool) []SearchResultItem {
	all := make([]SearchResultItem, 0, len(localItems)+len(peerItems))
	all = append(all, localItems...)
	all = append(all, peerItems...)
	if len(all) == 0 {
		return all
	}

	groupKey := func(it SearchResultItem) string {
		if versionFiltered {
			return it.Entry.Identifier + "\x00" + it.Entry.Version
		}
		return it.Entry.Identifier
	}

	order := make([]string, 0, len(all))
	groups := make(map[string][]SearchResultItem, len(all))
	for _, it := range all {
		k := groupKey(it)
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], it)
	}

	out := make([]SearchResultItem, 0, len(order))
	for _, k := range order {
		group := groups[k]
		if len(group) == 1 {
			out = append(out, group[0])
			continue
		}
		if versionFiltered {
			out = append(out, pickPreferredDuplicate(group))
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
		winVersion := group[LatestVersionKey(cands)].Entry.Version
		var sameVersion []SearchResultItem
		for _, g := range group {
			if g.Entry.Version == winVersion {
				sameVersion = append(sameVersion, g)
			}
		}
		out = append(out, pickPreferredDuplicate(sameVersion))
	}

	slices.SortFunc(out, func(a, b SearchResultItem) int {
		if c := cmp.Compare(b.Score, a.Score); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Entry.Identifier, b.Entry.Identifier); c != 0 {
			return c
		}
		return cmp.Compare(a.Entry.Version, b.Entry.Version)
	})
	return out
}

func pickPreferredDuplicate(items []SearchResultItem) SearchResultItem {
	best := items[0]
	for _, it := range items[1:] {
		if it.Score > best.Score {
			best = it
		}
	}
	// Merge unique TrustManifests from all duplicates of the same (identifier, version).
	seen := make(map[string]struct{}, len(best.Entry.TrustManifests))
	for _, tm := range best.Entry.TrustManifests {
		sig := tm.Contributor
		if tm.Signature != nil {
			sig += "\x00" + tm.Signature.JWS
		}
		seen[sig] = struct{}{}
	}
	for _, it := range items {
		for _, tm := range it.Entry.TrustManifests {
			sig := tm.Contributor
			if tm.Signature != nil {
				sig += "\x00" + tm.Signature.JWS
			}
			if _, ok := seen[sig]; !ok {
				seen[sig] = struct{}{}
				best.Entry.TrustManifests = append(best.Entry.TrustManifests, tm)
			}
		}
	}
	return best
}
