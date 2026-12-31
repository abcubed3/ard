package repoctx

import (
	"bytes"
	"strings"
	"testing"
)

func TestSemverHelpers(t *testing.T) {
	t.Parallel()
	if !IsValidSemver("v0.1.0") || IsValidSemver("0.1.0") || IsValidSemver("v1.2") {
		t.Fatal("unexpected IsValidSemver results")
	}
	if CompareSemver("v0.1.0-alpha.1", "v0.1.0") >= 0 {
		t.Fatal("prerelease must sort before final")
	}
	if got := MaxSemver("v0.1.0", "v0.2.0"); got != "v0.2.0" {
		t.Fatalf("MaxSemver = %q, want v0.2.0", got)
	}
	got, err := BumpSemver("v0.1.2", "minor")
	if err != nil || got != "v0.2.0" {
		t.Fatalf("BumpSemver = %q err=%v", got, err)
	}
	sorted := SortTagsDesc([]string{"v0.1.0", "v1.0.0", "v0.2.0"})
	if sorted[0] != "v1.0.0" || sorted[2] != "v0.1.0" {
		t.Fatalf("unexpected SortTagsDesc: %v", sorted)
	}
}

func TestPromptVersion(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	got, err := PromptVersion(strings.NewReader("\n"), &out, "> ", "v0.2.0", "v0.1.0")
	if err != nil || got != "v0.2.0" {
		t.Fatalf("PromptVersion default = %q err=%v", got, err)
	}
	got, err = PromptVersion(strings.NewReader("minor\n"), &out, "> ", "v0.2.0", "v0.1.0")
	if err != nil || got != "v0.2.0" {
		t.Fatalf("PromptVersion minor = %q err=%v", got, err)
	}
}

func TestParseCommitEntries(t *testing.T) {
	t.Parallel()
	raw := "abc1234\x1ffeat: add crawler\x1ffeat: add crawler\n\nBody\x1e\ndef5678\x1ffix: typo\x1ffix: typo\x1e"
	entries := ParseCommitEntries(raw)
	if len(entries) != 2 || entries[0].ShortSHA != "abc1234" || entries[1].Subject != "fix: typo" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
}
