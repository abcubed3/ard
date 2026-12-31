package changelog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateAndExtractNotes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	content := "# Changelog\n\n## [Unreleased]\n\n## [0.1.0] - 2026-12-31\n\n### Added\n\n- feat: initial release\n"
	if err := os.WriteFile(filepath.Join(dir, "CHANGELOG.md"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Validate(dir, "v0.1.0"); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if got := LatestVersion(dir); got != "v0.1.0" {
		t.Fatalf("LatestVersion = %q, want v0.1.0", got)
	}
	notes, err := ExtractNotes(dir, "v0.1.0", true)
	if err != nil {
		t.Fatalf("ExtractNotes: %v", err)
	}
	if !strings.Contains(notes, "ard.abcubed3.dev@v0.1.0") || !strings.Contains(notes, "initial release") {
		t.Fatalf("unexpected notes:\n%s", notes)
	}
	if err := Validate(dir, "v0.9.0"); err == nil {
		t.Fatal("expected error for missing version section")
	}
}
