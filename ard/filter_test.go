// Tests the ARD §5.3.1 Filter Path Profile (RFC 9535 subset), @context matching, and Explore facet extraction.

package ard

import (
	"reflect"
	"testing"
)

func TestParseFilterPathAndValidateFilter(t *testing.T) {
	valid := []string{
		"$.foo",
		"$.foo.bar",
		"$.foo.*",
		"$.foo[*]",
		"$['ucp:currencies']",
		`$["escaped\"key"]`,
		"$['a'].b[*].c",
	}
	for _, p := range valid {
		segs, err := parseFilterPath(p)
		if err != nil || len(segs) == 0 {
			t.Errorf("parseFilterPath(%q) unexpected error: %v", p, err)
		}
	}

	invalid := []string{
		"foo",
		"$",
		"$..foo",
		"$.foo[?@.a]",
		"$.foo[0]",
		"$.foo[0:2]",
		"$.*",
		"$[*]",
		"$.foo*",
		"$.foo-bar",
		"$.",
		"$[",
		"$[*x]",
		"$['unterminated",
		"$['']",
		"$foo",
	}
	for _, p := range invalid {
		if _, err := parseFilterPath(p); err == nil {
			t.Errorf("parseFilterPath(%q) expected error, got nil", p)
		}
	}

	if err := ValidateFilter(map[string]any{"publisher": "acme.com", "$.tags[*]": "coffee"}); err != nil {
		t.Fatalf("ValidateFilter valid: %v", err)
	}
	if err := ValidateFilter(map[string]any{"$..bad": "x"}); err == nil {
		t.Fatalf("ValidateFilter expected error on descendant path")
	}
}

func TestMatchesFilterAndFallback(t *testing.T) {
	entry := Entry{
		Identifier: "urn:air:veloce.example:commerce/espresso:agent",
		Type:       MediaTypeMCPServerCard,
		Tags:       []string{"coffee", "espresso"},
		Extensions: map[string]any{
			"ucp:currencies": []string{"USD", "EUR"},
			"ucp:active":     true,
			"ucp:tier":       2.0,
			"ucp:meta": map[string]any{
				"region": "us-west",
				"nested": map[string]any{"ok": true},
			},
		},
	}
	defaultCtx := map[string]string{"ucp": "https://example.org/ucp#"}
	queryCtx := []any{map[string]string{"c": "https://example.org/ucp#"}}

	ok, err := MatchesFilter(entry, nil, nil)
	if err != nil || !ok {
		t.Fatalf("empty filter: got (%v, %v), want (true, nil)", ok, err)
	}

	cases := []struct {
		name   string
		filter map[string]any
		qCtx   any
		defCtx map[string]string
		want   bool
	}{
		{
			name:   "publisher match",
			filter: map[string]any{"publisher": "veloce.example"},
			want:   true,
		},
		{
			name:   "fallback context prefixed term",
			filter: map[string]any{"c:currencies": []string{"GBP", "EUR"}},
			qCtx:   queryCtx,
			defCtx: defaultCtx,
			want:   true,
		},
		{
			name:   "bool scalar",
			filter: map[string]any{"c:active": true},
			qCtx:   queryCtx,
			defCtx: defaultCtx,
			want:   true,
		},
		{
			name:   "float scalar",
			filter: map[string]any{"c:tier": 2.0},
			qCtx:   queryCtx,
			defCtx: defaultCtx,
			want:   true,
		},
		{
			name:   "wildcard over map",
			filter: map[string]any{"$['c:meta'].*": "us-west"},
			qCtx:   queryCtx,
			defCtx: defaultCtx,
			want:   true,
		},
		{
			name:   "wildcard over array",
			filter: map[string]any{"$.tags[*]": []any{"tea", "coffee"}},
			want:   true,
		},
		{
			name:   "single segment path",
			filter: map[string]any{"$.type": MediaTypeMCPServerCard},
			want:   true,
		},
		{
			name:   "object never equals scalar",
			filter: map[string]any{"$['c:meta']": "us-west"},
			qCtx:   queryCtx,
			defCtx: defaultCtx,
			want:   false,
		},
		{
			name:   "missing field",
			filter: map[string]any{"$.missing": "x"},
			want:   false,
		},
		{
			name:   "empty target list skipped",
			filter: map[string]any{"publisher": []any{}},
			want:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, rErr := MatchesFilterWithFallback(entry, tc.filter, tc.qCtx, tc.defCtx)
			if rErr != nil {
				t.Fatalf("unexpected error: %v", rErr)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}

	if _, rErr := MatchesFilter(entry, map[string]any{"$..bad": "x"}, nil); rErr == nil {
		t.Fatalf("expected error on invalid path")
	}
}

func TestExtractFacetValuesAndFallback(t *testing.T) {
	entry := Entry{
		Identifier: "urn:air:veloce.example:commerce/espresso:agent",
		Type:       MediaTypeMCPServerCard,
		Tags:       []string{"espresso", "coffee", "coffee", ""},
		Extensions: map[string]any{
			"ucp:currencies": []string{"USD", "EUR"},
			"ucp:active":     true,
			"ucp:inactive":   false,
			"ucp:tier":       2.0,
			"ucp:obj":        map[string]any{"a": "b"},
		},
	}
	defaultCtx := map[string]string{"ucp": "https://example.org/ucp#"}
	qCtx := map[string]string{"c": "https://example.org/ucp#"}

	vals, err := ExtractFacetValues(entry, "publisher", nil)
	if err != nil || !reflect.DeepEqual(vals, []string{"veloce.example"}) {
		t.Fatalf("publisher facet = (%v, %v)", vals, err)
	}

	nonURN := Entry{Identifier: "https://example.com/a", Type: MediaTypeMCPServerCard}
	if vals, err := ExtractFacetValues(nonURN, "publisher", nil); err != nil || vals != nil {
		t.Fatalf("non-URN publisher facet = (%v, %v), want (nil, nil)", vals, err)
	}

	vals, err = ExtractFacetValues(entry, "tags", nil)
	if err != nil || !reflect.DeepEqual(vals, []string{"coffee", "espresso"}) {
		t.Fatalf("tags facet = (%v, %v)", vals, err)
	}

	vals, err = ExtractFacetValuesWithFallback(entry, "c:currencies", qCtx, defaultCtx)
	if err != nil || !reflect.DeepEqual(vals, []string{"EUR", "USD"}) {
		t.Fatalf("c:currencies facet = (%v, %v)", vals, err)
	}

	vals, err = ExtractFacetValuesWithFallback(entry, "$['c:active']", qCtx, defaultCtx)
	if err != nil || !reflect.DeepEqual(vals, []string{"true"}) {
		t.Fatalf("bool true facet = (%v, %v)", vals, err)
	}

	vals, err = ExtractFacetValuesWithFallback(entry, "$['c:inactive']", qCtx, defaultCtx)
	if err != nil || !reflect.DeepEqual(vals, []string{"false"}) {
		t.Fatalf("bool false facet = (%v, %v)", vals, err)
	}

	vals, err = ExtractFacetValuesWithFallback(entry, "$['c:tier']", qCtx, defaultCtx)
	if err != nil || !reflect.DeepEqual(vals, []string{"2"}) {
		t.Fatalf("number facet = (%v, %v)", vals, err)
	}

	vals, err = ExtractFacetValuesWithFallback(entry, "$['c:obj']", qCtx, defaultCtx)
	if err != nil || len(vals) != 0 {
		t.Fatalf("object facet = (%v, %v), want empty", vals, err)
	}

	vals, err = ExtractFacetValuesWithFallback(entry, "$['c:obj'].a", qCtx, defaultCtx)
	if err != nil || !reflect.DeepEqual(vals, []string{"b"}) {
		t.Fatalf("nested object facet = (%v, %v)", vals, err)
	}

	if _, err := ExtractFacetValues(entry, "$..bad", nil); err == nil {
		t.Fatalf("expected error on invalid facet path")
	}
}
