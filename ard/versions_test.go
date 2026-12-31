// Tests SemVer 2.0.0 parsing/precedence and ARD §4.6 latest-version selection and tie-breaking.

package ard

import "testing"

func TestParseSemVerAndCompare(t *testing.T) {
	sv, ok := ParseSemVer("1.2.3-alpha.1+build.42")
	if !ok || sv.Major != 1 || sv.Minor != 2 || sv.Patch != 3 || sv.Build != "build.42" || len(sv.PreRelease) != 2 {
		t.Fatalf("ParseSemVer valid mismatch: %+v ok=%v", sv, ok)
	}
	for _, bad := range []string{"", "v1.2.3", "01.2.3", "1.2", "1.2.3-01", "1.2.3-", "1.2.3+", "1.2.3-a!b", "1.2.a"} {
		if _, ok := ParseSemVer(bad); ok {
			t.Errorf("ParseSemVer(%q) expected invalid", bad)
		}
	}

	mustSV := func(s string) SemVer {
		t.Helper()
		v, ok := ParseSemVer(s)
		if !ok {
			t.Fatalf("ParseSemVer(%q) failed", s)
		}
		return v
	}

	cmpCases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "2.0.0", -1},
		{"2.1.0", "2.0.9", 1},
		{"1.2.1", "1.2.2", -1},
		{"1.0.0", "1.0.0+build.1", 0},
		{"1.0.0+a", "1.0.0+b", 0},
		{"1.0.0", "1.0.0-alpha", 1},
		{"1.0.0-alpha", "1.0.0", -1},
		{"1.0.0-alpha.2", "1.0.0-alpha.10", -1},
		{"1.0.0-1", "1.0.0-alpha", -1},
		{"1.0.0-alpha", "1.0.0-1", 1},
		{"1.0.0-alpha", "1.0.0-beta", -1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
	}
	for _, tc := range cmpCases {
		if got := CompareSemVer(mustSV(tc.a), mustSV(tc.b)); got != tc.want {
			t.Errorf("CompareSemVer(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestSelectLatestByIdentifierAndLatestVersionKey(t *testing.T) {
	if got := SelectLatestByIdentifier(nil); got != nil {
		t.Fatalf("expected nil for empty input")
	}

	entries := []Entry{
		{Identifier: "urn:air:a.example:single", Version: "1.0.0"},
		// All-SemVer with build tie-break via UpdatedAt/URL.
		{Identifier: "urn:air:a.example:sv", Version: "1.0.0+a", UpdatedAt: "2026-01-01T00:00:00Z", URL: "https://a.example/1"},
		{Identifier: "urn:air:a.example:sv", Version: "1.0.0+b", UpdatedAt: "2026-01-01T00:00:00Z", URL: "https://a.example/2"},
		{Identifier: "urn:air:a.example:sv", Version: "1.0.0+c", UpdatedAt: "2026-01-02T00:00:00Z", URL: "https://a.example/3"},
		// Non-SemVer, all RFC 3339 timestamps.
		{Identifier: "urn:air:a.example:ts", Version: "rev-1", UpdatedAt: "2026-01-01T00:00:00Z"},
		{Identifier: "urn:air:a.example:ts", Version: "rev-2", UpdatedAt: "2026-02-01T00:00:00Z"},
		// Lexicographical fallback.
		{Identifier: "urn:air:a.example:lex", Version: "a", UpdatedAt: "bad"},
		{Identifier: "urn:air:a.example:lex", Version: "z", UpdatedAt: "bad"},
	}
	latest := SelectLatestByIdentifier(entries)
	if len(latest) != 4 {
		t.Fatalf("got %d latest entries, want 4", len(latest))
	}
	if latest[1].Version != "1.0.0+c" || latest[2].Version != "rev-2" || latest[3].Version != "z" {
		t.Fatalf("unexpected latest selections: %+v", latest)
	}

	// Deterministic tie-break when UpdatedAt and Version match.
	if deterministicTieBreak(
		Entry{UpdatedAt: "2026-01-01T00:00:00Z", Version: "1.0.0", URL: "https://a"},
		Entry{UpdatedAt: "2026-01-01T00:00:00Z", Version: "1.0.0", URL: "https://b"},
	) >= 0 {
		t.Fatalf("expected URL tie-break < 0")
	}

	// LatestVersionKey across single, SemVer, RFC 3339, and lexicographical cases.
	type cand = struct {
		Version   string
		UpdatedAt string
	}
	if got := LatestVersionKey([]cand{{Version: "1.0.0"}}); got != 0 {
		t.Fatalf("single candidate got %d, want 0", got)
	}
	if got := LatestVersionKey([]cand{{Version: "1.0.0"}, {Version: "2.0.0"}, {Version: "1.5.0"}}); got != 1 {
		t.Fatalf("semver got %d, want 1", got)
	}
	if got := LatestVersionKey([]cand{
		{Version: "r1", UpdatedAt: "2026-01-01T00:00:00Z"},
		{Version: "r2", UpdatedAt: "2026-03-01T00:00:00Z"},
	}); got != 1 {
		t.Fatalf("timestamp got %d, want 1", got)
	}
	if got := LatestVersionKey([]cand{
		{Version: "alpha", UpdatedAt: "bad"},
		{Version: "gamma", UpdatedAt: "bad"},
	}); got != 1 {
		t.Fatalf("lexicographical got %d, want 1", got)
	}
}
