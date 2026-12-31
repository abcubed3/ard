// Package check implements standalone module verification, gorelease API
// compatibility checks, and dynamic Go fuzz target execution for ard.
package check

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/abcubed3/ard/tools/internal/doccheck"
	"github.com/abcubed3/ard/tools/internal/mkproxy"
	"github.com/abcubed3/ard/tools/internal/repoctx"
	"github.com/abcubed3/ard/tools/internal/version"
)

const expectedApache2TermsSHA256 = "a6cba85bc92e0cff7a450b1d873c0eaa2e9fc96bf472df0247a26bec77bf3ff9"

var (
	reReplaceDirective = regexp.MustCompile(`(?m)^[ \t]*replace([ \t]|\()`)
	reRequireDirective = regexp.MustCompile(`(?m)^[ \t]*require([ \t]|\()`)
	reARDTagAt         = regexp.MustCompile(`ard\.abcubed3\.dev(/cmd/ard)?@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?`)
	reMinorSeriesToken = regexp.MustCompile("`v[0-9]+\\.[0-9]+\\.x`")
)

// StandaloneOptions configures RunStandalone.
type StandaloneOptions struct {
	WriteProxyDir string
	Version       string
	CheckDocsOnly bool
}

// RunStandalone verifies standalone (GOWORK=off) module isolation, LICENSE and
// zero-dependency go.mod hygiene, README/site/sample version alignment, and GoDoc checks.
func RunStandalone(ctx context.Context, root string, opts StandaloneOptions) error {
	vcs, err := repoctx.DetectVCS(root)
	if err != nil {
		return err
	}

	ver := strings.TrimSpace(opts.Version)
	if ver == "" {
		ver = strings.TrimSpace(os.Getenv("STANDALONE_VERSION"))
	}
	if ver == "" {
		ver = version.Current(ctx, root, vcs)
	}

	goBin := repoctx.GoBin(ctx)

	modDir := filepath.Join(root, repoctx.ModuleDir)

	if opts.WriteProxyDir != "" {
		if err := os.MkdirAll(opts.WriteProxyDir, 0o750); err != nil {
			return err
		}
		absProxyDir, err := filepath.Abs(opts.WriteProxyDir)
		if err != nil {
			return err
		}
		if err := mkproxy.WriteModules(absProxyDir, []string{modDir}, []string{ver}); err != nil {
			return err
		}
		fmt.Printf("Wrote standalone GOPROXY archive (%s) to %s\n", ver, absProxyDir)
		return nil
	}

	if err := assertVersionsAligned(root, ver); err != nil {
		return err
	}

	fmt.Println("=== Checking GoDoc Example* coverage and doc.go links ===")
	if err := doccheck.Run(root); err != nil {
		return err
	}

	if opts.CheckDocsOnly {
		fmt.Println("=== All docs and GoDoc checks passed ===")
		return nil
	}

	if err := AssertModuleHygiene(root); err != nil {
		return err
	}

	workTmp, err := os.MkdirTemp("", "ard-standalone-*")
	if err != nil {
		return err
	}
	defer removeWritable(workTmp)

	proxyDir := filepath.Join(workTmp, "proxy")
	if err := os.MkdirAll(proxyDir, 0o750); err != nil {
		return err
	}
	if err := mkproxy.WriteModules(proxyDir, []string{modDir}, []string{ver}); err != nil {
		return err
	}

	isolatedGoModCache := filepath.Join(workTmp, "gomodcache")
	if err := os.MkdirAll(isolatedGoModCache, 0o750); err != nil {
		return err
	}

	isoEnv := repoctx.MergeEnv(map[string]string{
		"CGO_ENABLED": "0",
		"GOTOOLCHAIN": "local",
		"GOWORK":      "off",
		"GOSUMDB":     "off",
		"GOPROXY":     "file://" + proxyDir + ",off",
		"GOMODCACHE":  isolatedGoModCache,
		"GOFLAGS":     "-modcacherw",
	})

	fmt.Printf("=== Verifying standalone %s (GOWORK=off, CGO_ENABLED=0) ===\n", repoctx.ModulePath)
	scratchRoot := filepath.Join(workTmp, "src")
	if err := copyModuleDir(modDir, scratchRoot); err != nil {
		return err
	}
	if err := repoctx.Run(ctx, scratchRoot, isoEnv, goBin, "test", "-mod=readonly", "./..."); err != nil {
		return fmt.Errorf("standalone test failed for %s: %w", repoctx.ModulePath, err)
	}
	if err := assertFilesIdentical(filepath.Join(modDir, "go.mod"), filepath.Join(scratchRoot, "go.mod"), repoctx.ModuleDir+"/go.mod"); err != nil {
		return err
	}
	if err := repoctx.Run(ctx, scratchRoot, isoEnv, goBin, "list", "-m", "all"); err != nil {
		return err
	}

	for _, mod := range []string{"samples", "tools"} {
		modDir := filepath.Join(root, mod)
		if _, err := os.Stat(filepath.Join(modDir, "go.mod")); os.IsNotExist(err) {
			continue
		}
		fmt.Printf("=== Verifying standalone %s manifest (GOWORK=off) ===\n", mod)
		env := repoctx.MergeEnv(map[string]string{"GOWORK": "off"})
		if err := repoctx.Run(ctx, modDir, env, goBin, "list", "-test", "-mod=readonly", "./..."); err != nil {
			return fmt.Errorf("standalone %s manifest check failed (run GOWORK=off go mod tidy in %s): %w", mod, mod, err)
		}
	}

	fmt.Println("=== All standalone module checks passed ===")
	return nil
}

// AssertModuleHygiene verifies canonical Apache-2.0 LICENSE and zero-dependency
// go.mod invariants for root ard.abcubed3.dev and tools/.
func AssertModuleHygiene(root string) error {
	fmt.Println("=== Checking module manifest and LICENSE invariants ===")

	rootLic := filepath.Join(root, "LICENSE")
	info, err := os.Lstat(rootLic)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("root LICENSE must exist as a regular file (not a symlink)")
	}
	rootLicBytes, err := os.ReadFile(rootLic) //nolint:gosec // repo-relative path
	if err != nil {
		return err
	}
	lines := strings.SplitAfter(string(rootLicBytes), "\n")
	if len(lines) > 176 {
		lines = lines[:176]
	}
	sum := sha256.Sum256([]byte(strings.Join(lines, "")))
	actualSHA := hex.EncodeToString(sum[:])
	if actualSHA != expectedApache2TermsSHA256 {
		return fmt.Errorf("root LICENSE lines 1-176 do not match canonical Apache-2.0 text\n  expected sha256: %s\n  actual sha256:   %s", expectedApache2TermsSHA256, actualSHA)
	}

	modLic := filepath.Join(root, repoctx.ModuleDir, "LICENSE")
	mInfo, err := os.Lstat(modLic)
	if err != nil || !mInfo.Mode().IsRegular() {
		return fmt.Errorf("%s/LICENSE must exist as a regular file (symlinks are excluded from module zips)", repoctx.ModuleDir)
	}
	modLicBytes, err := os.ReadFile(modLic) //nolint:gosec // repo-relative path
	if err != nil {
		return err
	}
	if !bytes.Equal(rootLicBytes, modLicBytes) {
		return fmt.Errorf("%s/LICENSE must be byte-identical to root LICENSE", repoctx.ModuleDir)
	}

	return AssertModuleInvariants(root)
}

// AssertModuleInvariants verifies ard/go.mod and tools/go.mod remain zero-dependency
// with no replace directives.
func AssertModuleInvariants(root string) error {
	for _, rel := range []string{repoctx.ModuleDir + "/go.mod", "tools/go.mod"} {
		full := filepath.Join(root, filepath.FromSlash(rel))
		data, err := os.ReadFile(full) //nolint:gosec // repo-relative path
		if err != nil {
			if rel == "tools/go.mod" && os.IsNotExist(err) {
				continue
			}
			return err
		}
		if reRequireDirective.Match(data) {
			return fmt.Errorf("%s must contain zero require directives", rel)
		}
		if reReplaceDirective.Match(data) {
			return fmt.Errorf("%s must contain zero replace directives", rel)
		}
	}
	return nil
}

func assertVersionsAligned(root, ver string) error {
	fmt.Printf("=== Checking README, ard/README, site, sample, and SECURITY.md version alignment (%s) ===\n", ver)
	series := "v" + repoctx.SemverMajorMinor(ver) + ".x"
	var errs []string

	checkContains := func(rel, expected string) {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) //nolint:gosec // repo-relative path
		if err != nil || !strings.Contains(string(b), expected) {
			errs = append(errs, fmt.Sprintf("%s must contain %q", rel, expected))
		}
	}

	checkContains("README.md", "go get "+repoctx.ModulePath+"@"+ver)
	checkContains("README.md", "go install "+repoctx.CLIImportPath+"@"+ver)
	checkContains("ard/README.md", "go get "+repoctx.ModulePath+"@"+ver)
	checkContains("ard/README.md", "go install "+repoctx.CLIImportPath+"@"+ver)
	checkContains("site/ard/index.html", "go get "+repoctx.ModulePath+"@"+ver)
	checkContains("site/ard/script.js", "go get "+repoctx.ModulePath+"@"+ver)
	checkContains("site/ard/script.js", "go install "+repoctx.CLIImportPath+"@"+ver)

	if got, err := repoctx.ReadGoModRequire(filepath.Join(root, "samples", "go.mod"), repoctx.ModulePath); err != nil || got != ver {
		errs = append(errs, fmt.Sprintf("samples/go.mod must require %s %s (got %q)", repoctx.ModulePath, ver, got))
	}

	for _, file := range []string{"README.md", "ard/README.md", "site/ard/index.html", "site/ard/script.js"} {
		if bad := findMismatchedTags(filepath.Join(root, filepath.FromSlash(file)), reARDTagAt, "@"+ver); len(bad) > 0 {
			errs = append(errs, fmt.Sprintf("%s contains mismatched version tag(s) (expected %s): %s", file, ver, strings.Join(bad, ", ")))
		}
	}

	errs = append(errs, checkSecurityMDVersions(root, series)...)

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "\n"))
	}
	return nil
}

func checkSecurityMDVersions(root, wantSeries string) []string {
	data, err := os.ReadFile(filepath.Join(root, "SECURITY.md")) //nolint:gosec // repo-relative path
	if err != nil {
		return []string{fmt.Sprintf("read SECURITY.md: %v", err)}
	}
	text := string(data)
	section := text
	if idx := strings.Index(section, "## Supported Versions"); idx >= 0 {
		section = section[idx+len("## Supported Versions"):]
		if nextIdx := strings.Index(section, "\n## "); nextIdx >= 0 {
			section = section[:nextIdx]
		}
	}

	var errs []string
	wantCell := "`" + wantSeries + "`"
	if !strings.Contains(section, "the active "+wantCell+" line") {
		errs = append(errs, fmt.Sprintf("SECURITY.md must reference 'the active %s line'", wantCell))
	}
	foundRow := false
	for line := range strings.SplitSeq(section, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "| `ard` | `ard.abcubed3.dev` |") {
			foundRow = true
			if !strings.Contains(line, wantCell) {
				errs = append(errs, fmt.Sprintf("SECURITY.md row for ard must list %s", wantCell))
			}
		}
	}
	if !foundRow {
		errs = append(errs, "SECURITY.md Supported Versions table is missing row for ard (ard.abcubed3.dev)")
	}
	for _, tok := range reMinorSeriesToken.FindAllString(section, -1) {
		if tok != wantCell {
			errs = append(errs, fmt.Sprintf("SECURITY.md Supported Versions section contains stale version series %s (expected %s)", tok, wantCell))
		}
	}
	return errs
}

func findMismatchedTags(path string, re *regexp.Regexp, expectedSuffix string) []string {
	data, err := os.ReadFile(path) //nolint:gosec // repo-relative path
	if err != nil {
		return nil
	}
	var bad []string
	for _, m := range re.FindAllString(string(data), -1) {
		if !strings.HasSuffix(m, expectedSuffix) {
			bad = append(bad, m)
		}
	}
	return bad
}

func assertFilesIdentical(src, dst, label string) error {
	a, err := os.ReadFile(src) //nolint:gosec // repo path
	if err != nil {
		return err
	}
	b, err := os.ReadFile(dst) //nolint:gosec // scratch path
	if err != nil {
		return err
	}
	if !bytes.Equal(a, b) {
		return fmt.Errorf("standalone test/build modified %s (run go mod tidy)", label)
	}
	return nil
}

// copyModuleDir copies the root ard module tree excluding VCS dirs, site/, and
// any nested directories that contain their own go.mod (samples/, tools/).
func copyModuleDir(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != src {
				name := d.Name()
				if name == ".git" || name == ".jj" || name == "site" {
					return filepath.SkipDir
				}
				if _, statErr := os.Stat(filepath.Join(path, "go.mod")); statErr == nil {
					return filepath.SkipDir
				}
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o750)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return copyFile(path, filepath.Join(dst, rel), info.Mode().Perm())
	})
}

func copyFile(src, dst string, perm fs.FileMode) (retErr error) {
	in, err := os.Open(src) //nolint:gosec // repo/temp copy
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm) //nolint:gosec // repo/temp copy
	if err != nil {
		return err
	}
	defer func() {
		if cErr := out.Close(); cErr != nil && retErr == nil {
			retErr = cErr
		}
	}()
	_, err = io.Copy(out, in)
	return err
}

func removeWritable(dir string) {
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, _ error) error {
		if d == nil {
			return nil
		}
		if info, err := d.Info(); err == nil {
			_ = os.Chmod(path, info.Mode()|0o200) //nolint:gosec // making temp dir removable
		}
		return nil
	})
	_ = os.RemoveAll(dir)
}
