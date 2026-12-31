package ard

import (
	"strings"
	"unicode"
)

// Limits applied by SanitizeRepresentativeQueries (§4.2).
const (
	MaxRepresentativeQueries  = 5
	MaxRepresentativeQueryLen = 160
)

// SanitizeRepresentativeQueries trims whitespace, strips control characters,
// truncates entries longer than MaxRepresentativeQueryLen, deduplicates
// case-insensitively, and caps the slice at MaxRepresentativeQueries.
func SanitizeRepresentativeQueries(queries []string) []string {
	seen := make(map[string]struct{}, len(queries))
	out := make([]string, 0, min(len(queries), MaxRepresentativeQueries))
	for _, raw := range queries {
		cleaned := cleanQueryString(raw)
		if cleaned == "" {
			continue
		}
		key := strings.ToLower(cleaned)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, cleaned)
		if len(out) >= MaxRepresentativeQueries {
			break
		}
	}
	return out
}

func cleanQueryString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsControl(r) {
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if unicode.IsSpace(r) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(r)
		lastSpace = false
	}
	res := strings.TrimSpace(b.String())
	if len(res) > MaxRepresentativeQueryLen {
		res = strings.TrimSpace(res[:MaxRepresentativeQueryLen])
	}
	return res
}
