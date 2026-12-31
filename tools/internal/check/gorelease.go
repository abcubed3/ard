package check

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/abcubed3/ard/tools/internal/mkproxy"
	"github.com/abcubed3/ard/tools/internal/repoctx"
	"github.com/abcubed3/ard/tools/internal/version"
)

// GoreleaseOptions configures RunGorelease.
type GoreleaseOptions struct {
	Version string
}

// FindGorelease locates the gorelease binary on PATH or under GOPATH/bin.
func FindGorelease(ctx context.Context, goBin string) (string, error) {
	if p, err := exec.LookPath("gorelease"); err == nil {
		return p, nil
	}
	gopathOut, err := repoctx.Output(ctx, "", nil, goBin, "env", "GOPATH")
	if err == nil {
		candidate := filepath.Join(strings.TrimSpace(gopathOut), "bin", "gorelease")
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("gorelease not found; install with: go install golang.org/x/exp/cmd/gorelease@%s", repoctx.PinnedGoreleaseVersion)
}

func resolveGoreleaseVersion(ctx context.Context, root string, vcs *repoctx.VCS, explicit string) (ver, note string, err error) {
	ver, err = version.ResolveExisting(ctx, root, vcs, explicit)
	if err != nil {
		return "", "", err
	}
	if strings.TrimSpace(explicit) != "" || !vcs.TagExistsLocal(ctx, repoctx.ModuleDir+"/"+ver) {
		return ver, "", nil
	}
	nextVer, bump, reason, err := version.Next(ctx, root, vcs, "auto", "")
	if err != nil {
		return "", "", err
	}
	note = fmt.Sprintf("Active version %s is already tagged; checking against auto-inferred next version %s (%s — %s)", ver, nextVer, bump, reason)
	return nextVer, note, nil
}

// RunGorelease runs gorelease API compatibility checks on ard.abcubed3.dev.
func RunGorelease(ctx context.Context, root string, opts GoreleaseOptions) error {
	vcs, err := repoctx.DetectVCS(root)
	if err != nil {
		return err
	}
	ver, verNote, err := resolveGoreleaseVersion(ctx, root, vcs, opts.Version)
	if err != nil {
		return err
	}
	if verNote != "" {
		fmt.Println(verNote)
	}
	goBin := repoctx.GoBin(ctx)
	activeToolchainOut, err := repoctx.Output(ctx, root, nil, goBin, "env", "GOVERSION")
	if err != nil {
		return err
	}
	activeToolchain := strings.TrimSpace(activeToolchainOut)
	proxyURL := repoctx.RunGoProxyURL()

	goreleaseBin, err := FindGorelease(ctx, goBin)
	if err != nil {
		return err
	}

	tmpDir, err := os.MkdirTemp("", "ard-gorelease-*")
	if err != nil {
		return err
	}
	defer removeWritable(tmpDir)

	modDir := filepath.Join(root, repoctx.ModuleDir)
	preProxyDir := filepath.Join(tmpDir, "proxy")
	if err := os.MkdirAll(preProxyDir, 0o750); err != nil {
		return err
	}
	if err := mkproxy.WriteModules(preProxyDir, []string{modDir}, []string{ver}); err != nil {
		return err
	}

	isolatedGoModCache := filepath.Join(tmpDir, "gomodcache")
	if err := os.MkdirAll(isolatedGoModCache, 0o750); err != nil {
		return err
	}

	scratchMod := filepath.Join(tmpDir, "src")
	if err := copyModuleDir(modDir, scratchMod); err != nil {
		return err
	}

	tags := vcs.ListLocalTags(ctx, repoctx.ModuleDir+"/v*")
	latestTag := ""
	prevTag := ""
	if len(tags) > 0 {
		latestTag = tags[0]
	}
	for _, t := range tags {
		if t != repoctx.ModuleDir+"/"+ver {
			prevTag = t
			break
		}
	}

	goDir := filepath.Dir(goBin)
	pathEnv := goDir + string(os.PathListSeparator) + os.Getenv("PATH")
	runGR := func(proxy string, args ...string) (string, error) {
		env := repoctx.MergeEnv(map[string]string{
			"PATH":        pathEnv,
			"GOWORK":      "off",
			"GOTOOLCHAIN": activeToolchain,
			"GOSUMDB":     "off",
			"GOMODCACHE":  isolatedGoModCache,
			"GOFLAGS":     "-modcacherw",
			"GOPROXY":     proxy,
		})
		return repoctx.Output(ctx, scratchMod, env, goreleaseBin, args...)
	}

	if latestTag == repoctx.ModuleDir+"/"+ver {
		publishedChain := proxyURL + "|file://" + preProxyDir + ",direct"
		fmt.Printf("Checking %s against published tag %s/%s...\n", repoctx.ModulePath, repoctx.ModuleDir, ver)
		out, _ := runGR(publishedChain, "-base="+ver)
		if strings.Contains(out, "## errors in release version") {
			fmt.Print(out)
			return fmt.Errorf("gorelease reported build errors for %s against published %s/%s", repoctx.ModulePath, repoctx.ModuleDir, ver)
		}
		if strings.Contains(out, "## incompatible changes") {
			fmt.Print(out)
			return fmt.Errorf("%s has incompatible API changes relative to published %s/%s", repoctx.ModulePath, repoctx.ModuleDir, ver)
		}
		fmt.Printf("OK: %s has no incompatible API changes relative to published %s/%s.\n", repoctx.ModulePath, repoctx.ModuleDir, ver)
		return nil
	}

	baseVer := "none"
	if prevTag != "" {
		baseVer = strings.TrimPrefix(prevTag, repoctx.ModuleDir+"/")
	}
	baseProxy := proxyURL + ",direct"
	if baseVer == "none" {
		baseProxy = "off"
	}

	fmt.Printf("Checking %s with gorelease -base=%s -version=%s...\n", repoctx.ModulePath, baseVer, ver)
	out, grErr := runGR(baseProxy, "-base="+baseVer, "-version="+ver)
	if grErr != nil {
		fmt.Print(out)
		return fmt.Errorf("gorelease failed (-base=%s -version=%s): %w", baseVer, ver, grErr)
	}
	if baseVer != "none" && strings.Contains(out, "## incompatible changes") {
		if repoctx.SemverMajor(baseVer) == "0" && repoctx.SemverMajor(ver) == "0" && repoctx.SemverMajorMinor(baseVer) == repoctx.SemverMajorMinor(ver) {
			fmt.Print(out)
			return fmt.Errorf("%s has incompatible API changes relative to %s; a v0.x patch bump (%s) is not allowed", repoctx.ModulePath, baseVer, ver)
		}
	}
	fmt.Printf("=== %s passed gorelease (-base=%s -version=%s) ===\n", repoctx.ModulePath, baseVer, ver)
	return nil
}
