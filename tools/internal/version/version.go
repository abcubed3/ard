// Package version derives the active release version from CHANGELOG.md and VCS
// tags, infers Conventional Commit semver bumps, prompts interactively on TTYs,
// and synchronizes README, sample go.mod, marketing site, and SECURITY.md versions.
package version

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/abcubed3/ard/tools/internal/changelog"
	"github.com/abcubed3/ard/tools/internal/repoctx"
)

const semverPattern = `v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?`

var (
	reARDAt        = regexp.MustCompile(`ard\.abcubed3\.dev@` + semverPattern)
	reARDCLIAt     = regexp.MustCompile(`ard\.abcubed3\.dev/cmd/ard@` + semverPattern)
	reARDSpace     = regexp.MustCompile(`ard\.abcubed3\.dev ` + semverPattern)
	reMinorSeries  = regexp.MustCompile("`v[0-9]+\\.[0-9]+\\.x`")
	reActiveLine   = regexp.MustCompile("the active `v[0-9]+\\.[0-9]+\\.x` line")
	reSkipCommit   = regexp.MustCompile(`^chore\(release\): (pin |prepare )`)
	reBreakingSubj = regexp.MustCompile(`^[a-zA-Z]+(\([^)]*\))?!:`)
	reBreakingBody = regexp.MustCompile(`(?m)^BREAKING[ -]CHANGE:`)
	reFeatCommit   = regexp.MustCompile(`^feat(\([^)]*\))?:`)
)

// ResolveMode controls how ResolveTarget selects a version when none is passed explicitly.
type ResolveMode int

const (
	// ModeExisting resolves the active prepared/released version without prompting.
	ModeExisting ResolveMode = iota
	// ModeNext resolves the next release version (auto-inferred or prompted on TTY).
	ModeNext
	// ModePublish resolves the version to tag/publish (auto or prompted on TTY).
	ModePublish
)

// ResolveOptions configures ResolveTarget.
type ResolveOptions struct {
	Mode     ResolveMode
	Explicit string
	Bump     string
	FromRef  string
	Auto     bool
	DryRun   bool
	Resume   bool
}

// Current returns the active repository version derived from CHANGELOG.md and VCS tags,
// falling back to "v0.1.0".
func Current(ctx context.Context, root string, v *repoctx.VCS) string {
	best := repoctx.MaxSemver(changelog.LatestVersion(root), repoctx.HighestTagVersion(ctx, v))
	if best == "" {
		return "v0.1.0"
	}
	return best
}

// ResolveExisting validates explicit if provided, otherwise returns Current.
func ResolveExisting(ctx context.Context, root string, v *repoctx.VCS, explicit string) (string, error) {
	if ver := strings.TrimSpace(explicit); ver != "" {
		if !repoctx.IsValidSemver(ver) {
			return "", fmt.Errorf("invalid version %q (expected semver with leading 'v', e.g. v0.1.0)", ver)
		}
		return ver, nil
	}
	return Current(ctx, root, v), nil
}

// InferBump determines the recommended semver bump ("patch", "minor", or "major")
// from Conventional Commits, honoring v0.x semantics (breaking changes bump minor on v0.x).
func InferBump(commits []repoctx.CommitEntry, currentVer string) (bump, reason string) {
	isV0 := repoctx.SemverMajor(currentVer) == "0"
	hasFeat := false
	for _, c := range commits {
		if reSkipCommit.MatchString(c.Subject) {
			continue
		}
		if reBreakingSubj.MatchString(c.Subject) || reBreakingBody.MatchString(c.Body) {
			if isV0 {
				return "minor", "breaking change on v0.x (" + c.Subject + ")"
			}
			return "major", "breaking change (" + c.Subject + ")"
		}
		if reFeatCommit.MatchString(c.Subject) {
			hasFeat = true
		}
	}
	if hasFeat {
		return "minor", "new feature commit(s)"
	}
	return "patch", "default patch bump"
}

// Next computes the next semver from Current using bump ("", "auto", "patch", "minor", or "major").
func Next(ctx context.Context, root string, v *repoctx.VCS, bump, fromRef string) (nextVer, resolvedBump, reason string, err error) {
	current := Current(ctx, root, v)
	resolvedBump = strings.TrimSpace(bump)
	switch resolvedBump {
	case "", "auto":
		commits, logErr := v.LogCommits(ctx, fromRef)
		if logErr != nil {
			resolvedBump = "patch"
			reason = "fallback patch bump (commit history unavailable)"
		} else {
			resolvedBump, reason = InferBump(commits, current)
		}
	case "patch", "minor", "major":
		reason = "explicit bump"
	default:
		return "", "", "", fmt.Errorf("invalid bump %q (expected auto, patch, minor, or major)", bump)
	}
	nextVer, err = repoctx.BumpSemver(current, resolvedBump)
	if err != nil {
		return "", "", "", err
	}
	return nextVer, resolvedBump, reason, nil
}

// ResolveTarget resolves a target version according to opts.Mode, supporting
// explicit versions, Conventional Commit auto-increment, and TTY prompting.
func ResolveTarget(ctx context.Context, root string, v *repoctx.VCS, opts ResolveOptions) (string, error) {
	if exp := strings.TrimSpace(opts.Explicit); exp != "" {
		if !repoctx.IsValidSemver(exp) {
			return "", fmt.Errorf("invalid version %q (expected semver with leading 'v', e.g. v0.1.0)", exp)
		}
		return exp, nil
	}

	current := Current(ctx, root, v)
	highestTag := repoctx.HighestTagVersion(ctx, v)
	clVer := changelog.LatestVersion(root)
	hasPrepared := clVer != "" && (highestTag == "" || repoctx.CompareSemver(clVer, highestTag) > 0)

	switch opts.Mode {
	case ModeExisting:
		return current, nil

	case ModeNext:
		if opts.Bump != "" {
			nextVer, resolvedBump, reason, err := Next(ctx, root, v, opts.Bump, opts.FromRef)
			if err != nil {
				return "", err
			}
			fmt.Printf("Version bump (%s — %s): %s -> %s\n", resolvedBump, reason, current, nextVer)
			return nextVer, nil
		}
		if hasPrepared {
			if opts.Auto || opts.DryRun || !repoctx.IsInteractiveTTY() {
				return clVer, nil
			}
			prompt := fmt.Sprintf("Target version [%s] (already in CHANGELOG.md; Enter to keep, or patch/minor/major/vX.Y.Z): ", clVer)
			return repoctx.PromptVersion(os.Stdin, os.Stdout, prompt, clVer, current)
		}
		nextVer, resolvedBump, reason, err := Next(ctx, root, v, "auto", opts.FromRef)
		if err != nil {
			return "", err
		}
		if opts.Auto || opts.DryRun || !repoctx.IsInteractiveTTY() {
			fmt.Printf("Auto-inferred version (%s — %s): %s -> %s\n", resolvedBump, reason, current, nextVer)
			return nextVer, nil
		}
		prompt := fmt.Sprintf("Target version [%s] (auto %s — %s; or patch/minor/major/vX.Y.Z): ", nextVer, resolvedBump, reason)
		return repoctx.PromptVersion(os.Stdin, os.Stdout, prompt, nextVer, current)

	case ModePublish:
		if opts.Auto || opts.Resume || !repoctx.IsInteractiveTTY() {
			return current, nil
		}
		if hasPrepared || (!v.TagExistsLocal(ctx, current) && !v.TagExistsLocal(ctx, repoctx.ModuleDir+"/"+current)) {
			prompt := fmt.Sprintf("Release version [%s] (or patch/minor/major/vX.Y.Z): ", current)
			return repoctx.PromptVersion(os.Stdin, os.Stdout, prompt, current, current)
		}
		nextVer, resolvedBump, reason, err := Next(ctx, root, v, "auto", opts.FromRef)
		if err != nil {
			return "", err
		}
		prompt := fmt.Sprintf("Latest version %s is already tagged. Target version [%s] (auto %s — %s; or patch/minor/major/vX.Y.Z): ", current, nextVer, resolvedBump, reason)
		return repoctx.PromptVersion(os.Stdin, os.Stdout, prompt, nextVer, current)

	default:
		return current, nil
	}
}

// Show prints the active derived version, auto-inferred next version, CHANGELOG.md
// heading, and latest local tag.
func Show(ctx context.Context, root string, v *repoctx.VCS, w io.Writer) error {
	current := Current(ctx, root, v)
	clVer := changelog.LatestVersion(root)
	if clVer == "" {
		clVer = "(none)"
	}
	nextStr := "(unavailable)"
	if nextVer, bump, reason, err := Next(ctx, root, v, "auto", ""); err == nil {
		nextStr = fmt.Sprintf("%s (%s — %s)", nextVer, bump, reason)
	}
	rootTags := v.ListLocalTags(ctx, "v*")
	rootLatest := "(none)"
	if len(rootTags) > 0 {
		rootLatest = rootTags[0]
	}
	ardLatest := v.LatestModTagVer(ctx, repoctx.ModuleDir)
	if ardLatest == "" {
		ardLatest = "(none)"
	} else {
		ardLatest = repoctx.ModuleDir + "/" + ardLatest
	}
	_, _ = fmt.Fprintf(w, "%-16s %s\n", "Current version:", current)
	_, _ = fmt.Fprintf(w, "%-16s %s\n", "Next (auto):", nextStr)
	_, _ = fmt.Fprintf(w, "%-16s %s\n", "CHANGELOG.md:", clVer)
	_, _ = fmt.Fprintln(w, "Latest tags:")
	_, _ = fmt.Fprintf(w, "  %-10s %s\n", "root:", rootLatest)
	_, _ = fmt.Fprintf(w, "  %-10s %s\n", repoctx.ModuleDir+":", ardLatest)
	return nil
}

// Sync updates version references across README.md, ard/README.md, site/ard/index.html,
// site/ard/script.js, samples/go.mod, and SECURITY.md.
func Sync(root, ver string) error {
	if !repoctx.IsValidSemver(ver) {
		return fmt.Errorf("invalid version %q (expected semver with leading 'v', e.g. v0.1.0)", ver)
	}
	replaceInstallRefs := func(s string) string {
		s = reARDAt.ReplaceAllString(s, repoctx.ModulePath+"@"+ver)
		return reARDCLIAt.ReplaceAllString(s, repoctx.CLIImportPath+"@"+ver)
	}

	for _, rel := range []string{"README.md", "ard/README.md", "site/ard/index.html", "site/ard/script.js"} {
		if err := rewriteFile(root, rel, ver, replaceInstallRefs); err != nil {
			return err
		}
	}

	if err := rewriteFile(root, "samples/go.mod", ver, func(s string) string {
		lines := strings.Split(s, "\n")
		for i, line := range lines {
			if strings.Contains(line, "=>") {
				continue
			}
			lines[i] = reARDSpace.ReplaceAllString(line, repoctx.ModulePath+" "+ver)
		}
		return strings.Join(lines, "\n")
	}); err != nil {
		return err
	}

	return syncSecurityPolicy(root, ver)
}

func syncSecurityPolicy(root, ver string) error {
	minorSeries := "v" + repoctx.SemverMajorMinor(ver) + ".x"
	quotedSeries := "`" + minorSeries + "`"
	return rewriteFile(root, "SECURITY.md", minorSeries, func(s string) string {
		lines := strings.Split(s, "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, "| `ard` | `ard.abcubed3.dev` |") {
				lines[i] = reMinorSeries.ReplaceAllString(line, quotedSeries)
			}
		}
		updated := strings.Join(lines, "\n")
		return reActiveLine.ReplaceAllString(updated, "the active "+quotedSeries+" line")
	})
}

func rewriteFile(root, relPath, ver string, fn func(string) string) error {
	full := filepath.Join(root, filepath.FromSlash(relPath))
	data, err := os.ReadFile(full) //nolint:gosec // repo-relative path
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	updated := []byte(fn(string(data)))
	if bytes.Equal(data, updated) {
		return nil
	}
	if err := os.WriteFile(full, updated, 0o600); err != nil { //nolint:gosec // repo-relative path
		return err
	}
	fmt.Printf("Updated %s to %s\n", relPath, ver)
	return nil
}
