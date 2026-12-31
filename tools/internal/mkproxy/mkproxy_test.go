package mkproxy

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteModulesSkipsNestedAndChecksLicense(t *testing.T) {
	t.Parallel()
	modDir := t.TempDir()
	outDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module ard.abcubed3.dev\n\ngo 1.27\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "LICENSE"), []byte("Apache License 2.0"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "a.go"), []byte("package ard\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(modDir, "samples")
	if err := os.MkdirAll(nested, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "go.mod"), []byte("module example.com/nested\n\ngo 1.27\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "ignored.go"), []byte("package nested\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := WriteModules(outDir, []string{modDir}, []string{"v0.1.0"}); err != nil {
		t.Fatalf("WriteModules: %v", err)
	}

	zipPath := filepath.Join(outDir, "ard.abcubed3.dev", "@v", "v0.1.0.zip")
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("OpenReader: %v", err)
	}
	defer func() { _ = zr.Close() }()

	for _, f := range zr.File {
		if f.Name == "ard.abcubed3.dev@v0.1.0/samples/ignored.go" {
			t.Fatal("nested module file must be excluded from zip")
		}
	}
}
