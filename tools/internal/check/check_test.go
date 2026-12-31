package check

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverFuzzTargets(t *testing.T) {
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
	mustWrite("go.work", "go 1.27\n\nuse (\n\t./ard\n\t./tools\n)\n")
	mustWrite("ard/go.mod", "module ard.abcubed3.dev\n\ngo 1.27\n")
	mustWrite("ard/fuzz_test.go", "package ard\n\nimport \"testing\"\n\nfunc FuzzOne(f *testing.F) {}\n")
	mustWrite("tools/go.mod", "module github.com/abcubed3/ard/tools\n\ngo 1.27\n")
	mustWrite("samples/go.mod", "module example.com/nested\n\ngo 1.27\n")
	mustWrite("samples/fuzz_test.go", "package nested\n\nimport \"testing\"\n\nfunc FuzzIgnored(f *testing.F) {}\n")

	targets, err := DiscoverFuzzTargets(dir)
	if err != nil {
		t.Fatalf("DiscoverFuzzTargets: %v", err)
	}
	if len(targets) != 1 || targets[0].ModuleDir != "ard" || targets[0].Name != "FuzzOne" {
		t.Fatalf("unexpected targets: %+v", targets)
	}
}

func TestAssertModuleInvariants(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "ard"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ard/go.mod"), []byte("module ard.abcubed3.dev\n\ngo 1.27\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AssertModuleInvariants(dir); err != nil {
		t.Fatalf("AssertModuleInvariants: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ard/go.mod"), []byte("module ard.abcubed3.dev\n\ngo 1.27\n\nrequire example.com/x v1.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AssertModuleInvariants(dir); err == nil {
		t.Fatal("expected error for require directive in ard/go.mod")
	}
}
