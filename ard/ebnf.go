package ard

import (
	"fmt"
	"strings"
	"time"
)

// EBNFClause represents one parsed Appendix A filter clause for GET /agents.
type EBNFClause struct {
	field  string
	op     string // = | != | > | >= | < | <=
	values []string
}

var allowedEBNFFields = map[string]struct{}{
	"displayName":  {},
	"type":         {},
	"publisherId":  {},
	"identifier":   {},
	"version":      {},
	"createdAfter": {},
	"updatedAfter": {},
}

// ParseEBNFFilter parses an Appendix A filter expression for GET /agents
// (e.g. `type = 'application/mcp-server-card+json' AND updatedAfter > '2026-01-01'`).
func ParseEBNFFilter(raw string) ([]EBNFClause, *RegistryError) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	parts := splitTopLevelAND(s)
	clauses := make([]EBNFClause, 0, len(parts))
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if p == "" {
			return nil, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("empty clause in filter expression %q", raw))
		}
		c, err := parseSingleEBNFClause(p)
		if err != nil {
			return nil, err
		}
		clauses = append(clauses, c)
	}
	return clauses, nil
}

func splitTopLevelAND(s string) []string {
	var parts []string
	var inQuote byte
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote != 0 {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			inQuote = ch
			continue
		}
		if i+5 <= len(s) && strings.EqualFold(s[i:i+5], " AND ") {
			parts = append(parts, s[start:i])
			i += 4
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func parseSingleEBNFClause(clause string) (EBNFClause, *RegistryError) {
	ops := []string{">=", "<=", "!=", "=", ">", "<"}
	var opFound string
	opIdx := -1
	var inQuote byte
	for i := 0; i < len(clause); i++ {
		ch := clause[i]
		if inQuote != 0 {
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			inQuote = ch
			continue
		}
		for _, op := range ops {
			if strings.HasPrefix(clause[i:], op) {
				opFound = op
				opIdx = i
				break
			}
		}
		if opFound != "" {
			break
		}
	}
	if opIdx <= 0 || opFound == "" {
		return EBNFClause{}, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("invalid filter clause %q (expected field <op> value)", clause))
	}
	field := strings.TrimSpace(clause[:opIdx])
	if _, allowed := allowedEBNFFields[field]; !allowed {
		return EBNFClause{}, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("unsupported filter field %q", field))
	}
	valRaw := strings.TrimSpace(clause[opIdx+len(opFound):])
	if valRaw == "" {
		return EBNFClause{}, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("missing value in filter clause %q", clause))
	}
	valRaw = unquoteValue(valRaw)
	rawVals := strings.Split(valRaw, ",")
	vals := make([]string, 0, len(rawVals))
	for _, rv := range rawVals {
		v := strings.TrimSpace(unquoteValue(strings.TrimSpace(rv)))
		if v != "" {
			vals = append(vals, v)
		}
	}
	if len(vals) == 0 {
		return EBNFClause{}, newRegistryError("INVALID_ARGUMENT", fmt.Sprintf("empty value in filter clause %q", clause))
	}
	return EBNFClause{field: field, op: opFound, values: vals}, nil
}

func unquoteValue(s string) string {
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		return s[1 : len(s)-1]
	}
	return s
}

func matchesEBNFClauses(e Entry, createdAt time.Time, clauses []EBNFClause) bool {
	pubDomain, _, _, _ := ParseURN(e.Identifier)
	for _, c := range clauses {
		if !matchesSingleEBNFClause(e, pubDomain, createdAt, c) {
			return false
		}
	}
	return true
}

func matchesSingleEBNFClause(e Entry, pubDomain string, createdAt time.Time, c EBNFClause) bool {
	switch c.field {
	case "displayName":
		low := strings.ToLower(e.DisplayName)
		for _, v := range c.values {
			vl := strings.ToLower(v)
			if c.op == "=" && strings.Contains(low, vl) {
				return true
			}
			if c.op == "!=" && strings.Contains(low, vl) {
				return false
			}
		}
		return c.op == "!="
	case "type":
		return matchExactOrNeq(e.Type, c.op, c.values)
	case "publisherId":
		return matchExactOrNeq(pubDomain, c.op, c.values)
	case "identifier":
		return matchExactOrNeq(e.Identifier, c.op, c.values)
	case "version":
		return matchExactOrNeq(e.Version, c.op, c.values)
	case "createdAfter":
		return compareTimestampClause(createdAt, c.op, c.values[0])
	case "updatedAfter":
		ts, ok := parseRFC3339WithOffset(e.UpdatedAt)
		if !ok {
			return false
		}
		return compareTimestampClause(ts, c.op, c.values[0])
	default:
		return false
	}
}

func matchExactOrNeq(actual, op string, values []string) bool {
	for _, v := range values {
		if actual == v {
			return op == "="
		}
	}
	return op == "!="
}

func compareTimestampClause(actual time.Time, op, targetRaw string) bool {
	target, err := time.Parse(time.RFC3339, targetRaw)
	if err != nil {
		target, err = time.Parse("2006-01-02", targetRaw)
		if err != nil {
			return false
		}
	}
	switch op {
	case ">", "=":
		return actual.After(target)
	case ">=":
		return !actual.Before(target)
	case "<":
		return actual.Before(target)
	case "<=":
		return !actual.After(target)
	default:
		return false
	}
}
