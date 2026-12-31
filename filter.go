package ard

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

const (
	// DefaultNamespaceIRI is the ARD v1.0 base namespace for unprefixed terms (§4.1).
	DefaultNamespaceIRI = "https://agenticresourcediscovery.org/ns#"
)

// resolveContextMap layers caller-supplied @context (string, object, or array of strings/objects).
func resolveContextMap(ctxVal any) map[string]string {
	out := make(map[string]string)
	var apply func(v any)
	apply = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, raw := range x {
				if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
					out[k] = strings.TrimSpace(s)
				}
			}
		case map[string]string:
			for k, s := range x {
				if strings.TrimSpace(s) != "" {
					out[k] = strings.TrimSpace(s)
				}
			}
		case []any:
			for _, item := range x {
				apply(item)
			}
		}
	}
	apply(ctxVal)
	return out
}

// resolveTermIRI expands a plain or prefixed JSON-LD term name to its full IRI.
func resolveTermIRI(term string, ctxMap map[string]string) string {
	t := strings.TrimSpace(term)
	if t == "" {
		return ""
	}
	if strings.Contains(t, "://") {
		return t
	}
	if prefix, local, ok := strings.Cut(t, ":"); ok && prefix != "" && local != "" {
		if ns, exists := ctxMap[prefix]; exists {
			return ns + local
		}
		return t
	}
	return DefaultNamespaceIRI + t
}

// pathSegment represents one validated step in the ARD Filter Path Profile (RFC 9535 subset).
type pathSegment struct {
	wildcard bool
	name     string
}

// parseFilterPath parses a path key strictly against the ARD Filter Path Profile (§5.3.1):
//   - Must begin with '$' and have at least one child segment.
//   - Rejects descendant segments ('$..'), filter selectors ('[?...]'), index selectors ('[0]'),
//     slice selectors ('[0:2]'), multi-selector segments ('[a,b]'), and function calls.
//   - First segment MUST be a single name selector (not wildcard).
func parseFilterPath(raw string) ([]pathSegment, *RegistryError) {
	if !strings.HasPrefix(raw, "$") {
		return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("filter path %q must start with '$'", raw))
	}
	if len(raw) == 1 {
		return nil, newRegistryError("INVALID_ARGUMENT", "bare root '$' is not a valid filter path key")
	}
	i := 1
	var segs []pathSegment
	for i < len(raw) {
		switch raw[i] {
		case '.':
			if i+1 < len(raw) && raw[i+1] == '.' {
				return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("descendant segment '..' in %q is outside the ARD Filter Path Profile", raw))
			}
			i++
			start := i
			for i < len(raw) && raw[i] != '.' && raw[i] != '[' {
				ch := raw[i]
				if ch == '*' {
					if i != start || (i+1 < len(raw) && raw[i+1] != '.' && raw[i+1] != '[') {
						return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("invalid wildcard segment in %q", raw))
					}
					i++
					segs = append(segs, pathSegment{wildcard: true})
					start = -1
					break
				}
				if !isShorthandNameChar(ch) {
					return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("invalid character %q in shorthand segment of %q (use bracketed selector)", ch, raw))
				}
				i++
			}
			if start >= 0 {
				name := raw[start:i]
				if name == "" {
					return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("empty segment in filter path %q", raw))
				}
				segs = append(segs, pathSegment{name: name})
			}
		case '[':
			i++
			if i >= len(raw) {
				return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("unterminated bracket selector in %q", raw))
			}
			if raw[i] == '*' {
				i++
				if i >= len(raw) || raw[i] != ']' {
					return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("invalid wildcard bracket selector in %q", raw))
				}
				i++
				segs = append(segs, pathSegment{wildcard: true})
			} else if raw[i] == '\'' || raw[i] == '"' {
				quote := raw[i]
				i++
				var b strings.Builder
				closed := false
				for i < len(raw) {
					c := raw[i]
					if c == '\\' && i+1 < len(raw) {
						i++
						b.WriteByte(raw[i])
						i++
						continue
					}
					if c == quote {
						i++
						closed = true
						break
					}
					b.WriteByte(c)
					i++
				}
				if !closed || i >= len(raw) || raw[i] != ']' {
					return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("malformed quoted selector in %q", raw))
				}
				i++
				if b.Len() == 0 {
					return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("empty quoted selector in %q", raw))
				}
				segs = append(segs, pathSegment{name: b.String()})
			} else if raw[i] == '?' {
				return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("filter selector '[?...]' in %q is outside the ARD Filter Path Profile", raw))
			} else {
				return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("index/slice/multi-selector in %q is outside the ARD Filter Path Profile", raw))
			}
		default:
			return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("unexpected token at position %d in filter path %q", i, raw))
		}
	}
	if len(segs) == 0 {
		return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("filter path %q must include at least one segment", raw))
	}
	if segs[0].wildcard {
		return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("first segment of filter path %q must be a single name selector", raw))
	}
	return segs, nil
}

func isShorthandNameChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func entryToExpandedTermMap(e Entry) (map[string]any, map[string]any) {
	return entryToExpandedTermMapWithFallback(e, nil)
}

func entryToExpandedTermMapWithFallback(e Entry, fallbackCtx map[string]string) (map[string]any, map[string]any) {
	raw, err := json.Marshal(e)
	if err != nil {
		return map[string]any{}, map[string]any{}
	}
	var rawMap map[string]any
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		return map[string]any{}, map[string]any{}
	}
	var entryCtx map[string]string
	if len(fallbackCtx) > 0 {
		if e.Context == nil {
			entryCtx = resolveContextMap(fallbackCtx)
		} else {
			entryCtx = resolveContextMap([]any{fallbackCtx, e.Context})
		}
	} else {
		entryCtx = resolveContextMap(e.Context)
	}
	byIRI := make(map[string]any, len(rawMap))
	for k, v := range rawMap {
		if k == "@context" || k == "@id" {
			continue
		}
		iri := resolveTermIRI(k, entryCtx)
		byIRI[iri] = v
	}
	return rawMap, byIRI
}

func normalizeFilterValues(raw any) []any {
	if raw == nil {
		return nil
	}
	if arr, ok := raw.([]any); ok {
		return arr
	}
	if sArr, ok := raw.([]string); ok {
		out := make([]any, len(sArr))
		for i, s := range sArr {
			out[i] = s
		}
		return out
	}
	return []any{raw}
}

func evalPathSegments(root any, segs []pathSegment) []any {
	nodes := []any{root}
	for _, seg := range segs {
		var next []any
		for _, node := range nodes {
			if seg.wildcard {
				switch v := node.(type) {
				case []any:
					next = append(next, v...)
				case map[string]any:
					for _, child := range v {
						next = append(next, child)
					}
				}
			} else {
				if m, ok := node.(map[string]any); ok {
					if child, exists := m[seg.name]; exists {
						next = append(next, child)
					}
				}
			}
		}
		nodes = next
		if len(nodes) == 0 {
			return nil
		}
	}
	return nodes
}

func jsonScalarEquals(node, target any) bool {
	// Arrays and objects never equal scalar string constraint values (§5.3.1).
	switch node.(type) {
	case []any, map[string]any:
		return false
	}
	switch t := target.(type) {
	case string:
		ns, ok := node.(string)
		return ok && ns == t
	case bool:
		nb, ok := node.(bool)
		return ok && nb == t
	case float64:
		nf, ok := node.(float64)
		return ok && nf == t
	default:
		return fmt.Sprint(node) == fmt.Sprint(target)
	}
}

// ValidateFilter validates every filter key upfront before querying entries.
func ValidateFilter(filter map[string]any) *RegistryError {
	for key := range filter {
		if strings.HasPrefix(key, "$") {
			if _, err := parseFilterPath(key); err != nil {
				return err
			}
		}
	}
	return nil
}

// MatchesFilter evaluates an ARD §5.3.1 query.filter object against entry.
// OR within a single key; AND across keys.
func MatchesFilter(entry Entry, filter map[string]any, queryCtx any) (bool, *RegistryError) {
	return MatchesFilterWithFallback(entry, filter, queryCtx, nil)
}

// MatchesFilterWithFallback evaluates query.filter using defaultCtx as fallback
// namespace mappings for entries that omit those prefixes in their own @context.
func MatchesFilterWithFallback(entry Entry, filter map[string]any, queryCtx any, defaultCtx map[string]string) (bool, *RegistryError) {
	if len(filter) == 0 {
		return true, nil
	}
	qCtx := resolveContextMap(queryCtx)
	_, byIRI := entryToExpandedTermMapWithFallback(entry, defaultCtx)
	pubDomain, _, _, _ := ParseURN(entry.Identifier)

	for key, rawConstraint := range filter {
		targets := normalizeFilterValues(rawConstraint)
		if len(targets) == 0 {
			continue
		}

		var candidates []any
		switch {
		case key == "publisher":
			if pubDomain != "" {
				candidates = []any{pubDomain}
			}
		case strings.HasPrefix(key, "$"):
			segs, err := parseFilterPath(key)
			if err != nil {
				return false, err
			}
			firstIRI := resolveTermIRI(segs[0].name, qCtx)
			rootVal, exists := byIRI[firstIRI]
			if !exists {
				return false, nil
			}
			if len(segs) == 1 {
				candidates = []any{rootVal}
			} else {
				candidates = evalPathSegments(rootVal, segs[1:])
			}
		default:
			iri := resolveTermIRI(key, qCtx)
			val, exists := byIRI[iri]
			if !exists {
				return false, nil
			}
			if arr, ok := val.([]any); ok {
				candidates = arr
			} else {
				candidates = []any{val}
			}
		}

		matched := false
		for _, cand := range candidates {
			for _, target := range targets {
				if jsonScalarEquals(cand, target) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return false, nil
		}
	}
	return true, nil
}

// ExtractFacetValues returns all distinct scalar string values for an Explore facet field.
func ExtractFacetValues(entry Entry, field string, queryCtx any) ([]string, *RegistryError) {
	return ExtractFacetValuesWithFallback(entry, field, queryCtx, nil)
}

// ExtractFacetValuesWithFallback extracts facet values using defaultCtx as fallback
// namespace mappings for entries that omit those prefixes in their own @context.
func ExtractFacetValuesWithFallback(entry Entry, field string, queryCtx any, defaultCtx map[string]string) ([]string, *RegistryError) {
	qCtx := resolveContextMap(queryCtx)
	_, byIRI := entryToExpandedTermMapWithFallback(entry, defaultCtx)
	var nodes []any

	switch {
	case field == "publisher":
		if pub, _, _, ok := ParseURN(entry.Identifier); ok {
			return []string{pub}, nil
		}
		return nil, nil
	case strings.HasPrefix(field, "$"):
		segs, err := parseFilterPath(field)
		if err != nil {
			return nil, err
		}
		firstIRI := resolveTermIRI(segs[0].name, qCtx)
		rootVal, exists := byIRI[firstIRI]
		if !exists {
			return nil, nil
		}
		if len(segs) == 1 {
			nodes = []any{rootVal}
		} else {
			nodes = evalPathSegments(rootVal, segs[1:])
		}
	default:
		iri := resolveTermIRI(field, qCtx)
		val, exists := byIRI[iri]
		if !exists {
			return nil, nil
		}
		if arr, ok := val.([]any); ok {
			nodes = arr
		} else {
			nodes = []any{val}
		}
	}

	seen := make(map[string]struct{}, len(nodes))
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		var s string
		switch v := n.(type) {
		case string:
			s = v
		case bool:
			if v {
				s = "true"
			} else {
				s = "false"
			}
		case float64:
			s = formatJCSNumber(v)
		default:
			continue
		}
		if s == "" {
			continue
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out, nil
}
