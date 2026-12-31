package doccheck

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunPassesAndCatchesMissingExample(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustWrite := func(rel, body string) {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("go.work", "go 1.27\n\nuse ./ard\n")
	mustWrite("README.md", "# ard.abcubed3.dev\n")
	mustWrite("ard/go.mod", "module ard.abcubed3.dev\n\ngo 1.27\n")
	mustWrite("ard/README.md", "# ard.abcubed3.dev\n")
	mustWrite("ard/doc.go", "// Package ard provides [Foo].\npackage ard\n")
	mustWrite("ard/foo.go", "package ard\n\n// Foo does nothing.\nfunc Foo() {}\n")

	if err := Run(dir); err == nil {
		t.Fatal("expected error when runnable Example* is missing")
	}

	mustWrite("ard/example_test.go", "package ard_test\n\nimport \"fmt\"\n\nfunc ExampleFoo() {\n\tfmt.Println(\"ok\")\n\t// Output:\n\t// ok\n}\n")
	if err := Run(dir); err != nil {
		t.Fatalf("expected Run to pass, got: %v", err)
	}
}
