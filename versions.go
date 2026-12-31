package ard

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SemVer represents a parsed Semantic Versioning 2.0.0 version (§4.6).
type SemVer struct {
	Major      int64
	Minor      int64
	Patch      int64
	PreRelease []string
	Build      string
}

// ParseSemVer strictly parses a Semantic Versioning 2.0.0 string (no leading
// zeros on numeric identifiers, no 'v' prefix).
func ParseSemVer(raw string) (SemVer, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return SemVer{}, false
	}
	var build string
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		build = s[idx+1:]
		s = s[:idx]
		if !isValidDotIdentifiers(build, false) {
			return SemVer{}, false
		}
	}
	var pre []string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		preStr := s[idx+1:]
		s = s[:idx]
		if !isValidDotIdentifiers(preStr, true) {
			return SemVer{}, false
		}
		pre = strings.Split(preStr, ".")
	}
	core := strings.Split(s, ".")
	if len(core) != 3 {
		return SemVer{}, false
	}
	maj, ok1 := parseNonLeadingZeroUint(core[0])
	minV, ok2 := parseNonLeadingZeroUint(core[1])
	pat, ok3 := parseNonLeadingZeroUint(core[2])
	if !ok1 || !ok2 || !ok3 {
		return SemVer{}, false
	}
	return SemVer{
		Major:      maj,
		Minor:      minV,
		Patch:      pat,
		PreRelease: pre,
		Build:      build,
	}, true
}

func parseNonLeadingZeroUint(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func isValidDotIdentifiers(s string, checkNumericNoLeadingZero bool) bool {
	if s == "" {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" {
			return false
		}
		allDigits := true
		for i := range len(part) {
			c := part[i]
			if c >= '0' && c <= '9' {
				continue
			}
			allDigits = false
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' {
				continue
			}
			return false
		}
		if checkNumericNoLeadingZero && allDigits && len(part) > 1 && part[0] == '0' {
			return false
		}
	}
	return true
}

// CompareSemVer compares two parsed SemVer values per SemVer 2.0.0 §11
// (build metadata is ignored for precedence).
func CompareSemVer(a, b SemVer) int {
	if c := cmp.Compare(a.Major, b.Major); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Minor, b.Minor); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Patch, b.Patch); c != 0 {
		return c
	}
	// Release version has higher precedence than pre-release.
	if len(a.PreRelease) == 0 && len(b.PreRelease) == 0 {
		return 0
	}
	if len(a.PreRelease) == 0 {
		return 1
	}
	if len(b.PreRelease) == 0 {
		return -1
	}
	n := min(len(a.PreRelease), len(b.PreRelease))
	for i := range n {
		pa, pb := a.PreRelease[i], b.PreRelease[i]
		if pa == pb {
			continue
		}
		na, isNumA := parseNonLeadingZeroUint(pa)
		nb, isNumB := parseNonLeadingZeroUint(pb)
		switch {
		case isNumA && isNumB:
			return cmp.Compare(na, nb)
		case isNumA && !isNumB:
			return -1
		case !isNumA && isNumB:
			return 1
		default:
			return cmp.Compare(pa, pb)
		}
	}
	return cmp.Compare(len(a.PreRelease), len(b.PreRelease))
}

func parseRFC3339WithOffset(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return time.Time{}, false
		}
	}
	return t.UTC(), true
}

// SelectLatestByIdentifier selects the single latest version for each unique
// Entry.Identifier using strict ARD §4.6 ordering:
//  1. If EVERY candidate for an identifier has a valid SemVer 2.0.0 version,
//     order by SemVer §11 precedence.
//  2. Otherwise, if EVERY candidate has an RFC 3339 updatedAt with UTC offset,
//     order by updatedAt instant.
//  3. Fall back deterministically to lexicographical (version, updatedAt, url).
func SelectLatestByIdentifier(entries []Entry) []Entry {
	if len(entries) == 0 {
		return nil
	}
	order := make([]string, 0, len(entries))
	groups := make(map[string][]Entry, len(entries))
	for _, e := range entries {
		if _, exists := groups[e.Identifier]; !exists {
			order = append(order, e.Identifier)
		}
		groups[e.Identifier] = append(groups[e.Identifier], e)
	}
	out := make([]Entry, 0, len(order))
	for _, id := range order {
		group := groups[id]
		if len(group) == 1 {
			out = append(out, group[0])
			continue
		}
		out = append(out, pickLatestVersion(group))
	}
	return out
}

func pickLatestVersion(group []Entry) Entry {
	allSemVer := true
	semvers := make([]SemVer, len(group))
	for i, e := range group {
		sv, ok := ParseSemVer(e.Version)
		if !ok {
			allSemVer = false
			break
		}
		semvers[i] = sv
	}
	if allSemVer {
		bestIdx := 0
		for i := 1; i < len(group); i++ {
			c := CompareSemVer(semvers[i], semvers[bestIdx])
			if c > 0 || (c == 0 && deterministicTieBreak(group[i], group[bestIdx]) > 0) {
				bestIdx = i
			}
		}
		return group[bestIdx]
	}

	allTimestamps := true
	times := make([]time.Time, len(group))
	for i, e := range group {
		t, ok := parseRFC3339WithOffset(e.UpdatedAt)
		if !ok {
			allTimestamps = false
			break
		}
		times[i] = t
	}
	if allTimestamps {
		bestIdx := 0
		for i := 1; i < len(group); i++ {
			if times[i].After(times[bestIdx]) || (times[i].Equal(times[bestIdx]) && deterministicTieBreak(group[i], group[bestIdx]) > 0) {
				bestIdx = i
			}
		}
		return group[bestIdx]
	}

	sorted := slices.Clone(group)
	slices.SortFunc(sorted, func(a, b Entry) int {
		return -deterministicTieBreak(a, b)
	})
	return sorted[0]
}

// LatestVersionKey returns the version string (or "" for unversioned) of the
// winning latest entry among candidates sharing the same identifier.
func LatestVersionKey(candidates []struct {
	Version   string
	UpdatedAt string
}) int {
	if len(candidates) <= 1 {
		return 0
	}
	entries := make([]Entry, len(candidates))
	for i, c := range candidates {
		entries[i] = Entry{Identifier: "x", Version: c.Version, UpdatedAt: c.UpdatedAt}
	}
	allSemVer := true
	semvers := make([]SemVer, len(entries))
	for i, e := range entries {
		sv, ok := ParseSemVer(e.Version)
		if !ok {
			allSemVer = false
			break
		}
		semvers[i] = sv
	}
	if allSemVer {
		best := 0
		for i := 1; i < len(entries); i++ {
			c := CompareSemVer(semvers[i], semvers[best])
			if c > 0 || (c == 0 && cmp.Compare(entries[i].Version, entries[best].Version) > 0) {
				best = i
			}
		}
		return best
	}
	allTS := true
	times := make([]time.Time, len(entries))
	for i, e := range entries {
		t, ok := parseRFC3339WithOffset(e.UpdatedAt)
		if !ok {
			allTS = false
			break
		}
		times[i] = t
	}
	if allTS {
		best := 0
		for i := 1; i < len(entries); i++ {
			if times[i].After(times[best]) || (times[i].Equal(times[best]) && cmp.Compare(entries[i].Version, entries[best].Version) > 0) {
				best = i
			}
		}
		return best
	}
	best := 0
	for i := 1; i < len(entries); i++ {
		if cmp.Compare(entries[i].Version, entries[best].Version) > 0 {
			best = i
		}
	}
	return best
}

func deterministicTieBreak(a, b Entry) int {
	if c := cmp.Compare(a.UpdatedAt, b.UpdatedAt); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Version, b.Version); c != 0 {
		return c
	}
	return cmp.Compare(a.URL, b.URL)
}
