package version

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abcubed3/ard/tools/internal/repoctx"
)

func TestInferBump(t *testing.T) {
	t.Parallel()
	bump, _ := InferBump([]repoctx.CommitEntry{{Subject: "feat!: break API"}}, "v0.1.0")
	if bump != "minor" {
		t.Fatalf("v0.x breaking should bump minor, got %q", bump)
	}
	bump, _ = InferBump([]repoctx.CommitEntry{{Subject: "feat!: break API"}}, "v1.0.0")
	if bump != "major" {
		t.Fatalf("v1.x breaking should bump major, got %q", bump)
	}
	bump, _ = InferBump([]repoctx.CommitEntry{{Subject: "fix: minor tweak"}}, "v0.1.0")
	if bump != "patch" {
		t.Fatalf("fix should bump patch, got %q", bump)
	}
}

func TestSyncUpdatesAllTargets(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	files := map[string]string{
		"README.md":           "go get ard.abcubed3.dev@v0.1.0\ngo install ard.abcubed3.dev/cmd/ard@v0.1.0\n",
		"ard/README.md":       "go get ard.abcubed3.dev@v0.1.0\ngo install ard.abcubed3.dev/cmd/ard@v0.1.0\n",
		"site/ard/index.html": "<code>go get ard.abcubed3.dev@v0.1.0</code>\n",
		"site/ard/script.js":  "go get ard.abcubed3.dev@v0.1.0\ngo install ard.abcubed3.dev/cmd/ard@v0.1.0\n",
		"samples/go.mod":      "require (\n\tard.abcubed3.dev v0.1.0\n)\nreplace ard.abcubed3.dev => ../ard\n",
		"SECURITY.md":         "## Supported Versions\n\nthe active `v0.1.x` line\n\n| `ard` | `ard.abcubed3.dev` | `v0.1.x` | ok |\n",
	}
	for rel, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := Sync(dir, "v0.2.0"); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	got, _ := os.ReadFile(filepath.Join(dir, "samples/go.mod"))
	if !strings.Contains(string(got), "ard.abcubed3.dev v0.2.0") || !strings.Contains(string(got), "replace ard.abcubed3.dev => ../ard") {
		t.Fatalf("unexpected samples/go.mod:\n%s", got)
	}
	ardReadme, _ := os.ReadFile(filepath.Join(dir, "ard/README.md"))
	if !strings.Contains(string(ardReadme), "ard.abcubed3.dev@v0.2.0") {
		t.Fatalf("unexpected ard/README.md:\n%s", ardReadme)
	}
	sec, _ := os.ReadFile(filepath.Join(dir, "SECURITY.md"))
	if !strings.Contains(string(sec), "`v0.2.x`") {
		t.Fatalf("unexpected SECURITY.md:\n%s", sec)
	}
}
