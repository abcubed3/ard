// Tests ARD Appendix A EBNF filter parsing, field matching, and timestamp comparisons.

package ard

import (
	"testing"
	"time"
)

func TestParseEBNFFilter(t *testing.T) {
	t.Run("empty string", func(t *testing.T) {
		clauses, err := ParseEBNFFilter("   ")
		if err != nil || len(clauses) != 0 {
			t.Fatalf("got (%v, %v), want (nil, nil)", clauses, err)
		}
	})

	t.Run("multi clause and quoted values", func(t *testing.T) {
		expr := `type = 'application/mcp-server-card+json' and displayName = "Coffee AND Tea" AND publisherId != 'a.example, b.example'`
		clauses, err := ParseEBNFFilter(expr)
		if err != nil {
			t.Fatalf("ParseEBNFFilter: %v", err)
		}
		if len(clauses) != 3 {
			t.Fatalf("got %d clauses, want 3: %+v", len(clauses), clauses)
		}
		if clauses[0].field != "type" || clauses[0].op != "=" || clauses[0].values[0] != MediaTypeMCPServerCard {
			t.Fatalf("unexpected clause[0]: %+v", clauses[0])
		}
		if clauses[1].field != "displayName" || clauses[1].values[0] != "Coffee AND Tea" {
			t.Fatalf("unexpected clause[1]: %+v", clauses[1])
		}
		if clauses[2].field != "publisherId" || clauses[2].op != "!=" || len(clauses[2].values) != 2 || clauses[2].values[0] != "a.example" || clauses[2].values[1] != "b.example" {
			t.Fatalf("unexpected clause[2]: %+v", clauses[2])
		}
	})

	t.Run("escaped quote inside quoted value", func(t *testing.T) {
		expr := `displayName = "O\'Reilly AND Co" AND version = '1.0.0'`
		clauses, err := ParseEBNFFilter(expr)
		if err != nil {
			t.Fatalf("ParseEBNFFilter: %v", err)
		}
		if len(clauses) != 2 {
			t.Fatalf("got %d clauses, want 2", len(clauses))
		}
	})

	t.Run("error cases", func(t *testing.T) {
		for _, expr := range []string{
			"type = 'a' AND  AND version = '1'",
			"displayName",
			"unknownField = 'x'",
			"type =",
			"type = ''",
			"type = ' , '",
		} {
			if _, err := ParseEBNFFilter(expr); err == nil {
				t.Errorf("ParseEBNFFilter(%q) expected error, got nil", expr)
			}
		}
	})
}

func TestMatchesEBNFClausesAndTimestamps(t *testing.T) {
	createdAt := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	entry := Entry{
		Identifier:  "urn:air:veloce.example:commerce/espresso:agent",
		DisplayName: "Veloce Espresso MCP",
		Type:        MediaTypeMCPServerCard,
		Version:     "2.1.0",
		UpdatedAt:   "2026-07-01T00:00:00Z",
	}

	matchExprs := []string{
		`displayName = 'espresso'`,
		`displayName != 'tea'`,
		`type = 'application/mcp-server-card+json'`,
		`type != 'application/a2a-agent-card+json'`,
		`publisherId = 'veloce.example'`,
		`identifier = 'urn:air:veloce.example:commerce/espresso:agent'`,
		`version = '2.1.0'`,
		`createdAfter > '2026-06-01'`,
		`createdAfter >= '2026-06-15T12:00:00Z'`,
		`createdAfter < '2026-07-01'`,
		`createdAfter <= '2026-06-15T12:00:00Z'`,
		`updatedAfter > '2026-06-30T23:59:59Z'`,
		`updatedAfter = '2026-06-30'`,
	}
	for _, expr := range matchExprs {
		clauses, err := ParseEBNFFilter(expr)
		if err != nil {
			t.Fatalf("ParseEBNFFilter(%q): %v", expr, err)
		}
		if !matchesEBNFClauses(entry, createdAt, clauses) {
			t.Errorf("expected %q to match entry", expr)
		}
	}

	noMatchExprs := []string{
		`displayName = 'bakery'`,
		`displayName != 'espresso'`,
		`publisherId = 'other.example'`,
		`version = '9.9.9'`,
		`createdAfter > '2026-07-01'`,
		`updatedAfter < '2026-06-01'`,
		`updatedAfter > 'not-a-date'`,
	}
	for _, expr := range noMatchExprs {
		clauses, err := ParseEBNFFilter(expr)
		if err != nil {
			t.Fatalf("ParseEBNFFilter(%q): %v", expr, err)
		}
		if matchesEBNFClauses(entry, createdAt, clauses) {
			t.Errorf("expected %q NOT to match entry", expr)
		}
	}

	// Invalid UpdatedAt on entry returns false for updatedAfter.
	badTS := entry
	badTS.UpdatedAt = "invalid"
	clauses, err := ParseEBNFFilter(`updatedAfter > '2026-01-01'`)
	if err != nil {
		t.Fatalf("ParseEBNFFilter: %v", err)
	}
	if matchesEBNFClauses(badTS, createdAt, clauses) {
		t.Fatalf("expected invalid UpdatedAt not to match updatedAfter")
	}

	// Unsupported operator in compareTimestampClause and unknown field in matchesSingleEBNFClause.
	if compareTimestampClause(createdAt, "!=", "2026-01-01") {
		t.Fatalf("expected unsupported operator to return false")
	}
	if matchesSingleEBNFClause(entry, "veloce.example", createdAt, EBNFClause{field: "bogus", op: "=", values: []string{"x"}}) {
		t.Fatalf("expected unknown field to return false")
	}
}
