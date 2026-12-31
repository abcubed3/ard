// Package release implements single-module preparation, tagging, proxy
// polling, external smoke tests, and GitHub Release publishing for ard.abcubed3.dev.
package release

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/abcubed3/ard/tools/internal/changelog"
	"github.com/abcubed3/ard/tools/internal/check"
	"github.com/abcubed3/ard/tools/internal/repoctx"
	"github.com/abcubed3/ard/tools/internal/version"
)

// Options configures release commands.
type Options struct {
	Version       string
	Bump          string
	Auto          bool
	Commit        bool
	DryRun        bool
	PRMode        bool
	Branch        string
	PushBranch    bool
	Resume        bool
	GitHubRelease bool
	Draft         bool
	Prerelease    bool
	SkipPreflight bool
	SkipSmoke     bool
}

var releaseMetaPaths = []string{
	"CHANGELOG.md",
	"README.md",
	"SECURITY.md",
	"ard/README.md",
	"samples/go.mod",
	"site/ard/index.html",
	"site/ard/script.js",
}

type engine struct {
	root       string
	vcs        *repoctx.VCS
	opts       Options
	ver        string
	proxyURL   string
	goVersion  string
	goBin      string
	pollMax    int
	pollWait   time.Duration
	prPollMax  int
	prPollWait time.Duration
	httpClient *http.Client
}

func newEngine(ctx context.Context, root string, opts Options, mode version.ResolveMode) (*engine, error) {
	vcs, err := repoctx.DetectVCS(root)
	if err != nil {
		return nil, err
	}
	ver, err := version.ResolveTarget(ctx, root, vcs, version.ResolveOptions{
		Mode:     mode,
		Explicit: opts.Version,
		Bump:     opts.Bump,
		Auto:     opts.Auto,
		DryRun:   opts.DryRun,
		Resume:   opts.Resume,
	})
	if err != nil {
		return nil, err
	}
	return &engine{
		root:       root,
		vcs:        vcs,
		opts:       opts,
		ver:        ver,
		proxyURL:   repoctx.RunGoProxyURL(),
		goVersion:  repoctx.ReadGoVersion(root),
		goBin:      repoctx.GoBin(ctx),
		pollMax:    envInt("PROXY_POLL_ATTEMPTS", 60),
		pollWait:   time.Duration(envInt("PROXY_POLL_INTERVAL", 5)) * time.Second,
		prPollMax:  envInt("PR_MERGE_POLL_ATTEMPTS", 120),
		prPollWait: time.Duration(envInt("PR_MERGE_POLL_INTERVAL", 15)) * time.Second,
		httpClient: &http.Client{Timeout: 15 * time.Second},
	}, nil
}

// Prepare automates version inference/prompting, version sync, CHANGELOG generation,
// verification, and optional commit.
func Prepare(ctx context.Context, root string, opts Options) error {
	vcs, err := repoctx.DetectVCS(root)
	if err != nil {
		return err
	}
	nextVer, err := version.ResolveTarget(ctx, root, vcs, version.ResolveOptions{
		Mode:     version.ModeNext,
		Explicit: opts.Version,
		Bump:     opts.Bump,
		Auto:     opts.Auto,
		DryRun:   opts.DryRun,
	})
	if err != nil {
		return err
	}
	if opts.DryRun {
		if _, err := changelog.Add(ctx, root, vcs, nextVer, "", true); err != nil {
			return err
		}
		fmt.Println("(dry run; skipped sync, verify, and commit)")
		return nil
	}
	if err := version.Sync(root, nextVer); err != nil {
		return err
	}
	if _, err := changelog.Add(ctx, root, vcs, nextVer, "", false); err != nil {
		return err
	}
	if err := check.RunStandalone(ctx, root, check.StandaloneOptions{Version: nextVer}); err != nil {
		return err
	}
	if err := repoctx.Run(ctx, root, nil, repoctx.GoBin(ctx), "test", "-race", "./ard/...", "./tools/..."); err != nil {
		return err
	}
	if opts.Commit {
		committed, err := vcs.CommitFiles(ctx, "chore(release): prepare "+nextVer, releaseMetaPaths...)
		if err != nil {
			return err
		}
		if !committed {
			fmt.Println("No release preparation changes to commit.")
		}
	} else {
		fmt.Printf("Prepared %s. Review CHANGELOG.md, README.md, ard/README.md, SECURITY.md, samples/go.mod, and site/ard/, commit changes (or re-run with COMMIT=true), then run 'task release:publish'.\n", nextVer)
	}
	return nil
}

// Preflight runs clean-tree, changelog, tag, standalone, and gorelease checks.
func Preflight(ctx context.Context, root string, opts Options) error {
	e, err := newEngine(ctx, root, opts, version.ModeExisting)
	if err != nil {
		return err
	}
	return e.preflight(ctx)
}

// PreparePR updates release metadata and CHANGELOG.md on a non-protected PR branch.
func PreparePR(ctx context.Context, root string, opts Options) error {
	e, err := newEngine(ctx, root, opts, version.ModeNext)
	if err != nil {
		return err
	}
	fmt.Printf("=== Preparing release PR branch for %s ===\n", e.ver)
	if err := e.vcs.AssertCleanTree(ctx); err != nil {
		return err
	}
	branch := e.opts.Branch
	if branch == "" {
		branch = "release/" + e.ver
	}
	if err := e.vcs.PreparePRBranch(ctx, branch); err != nil {
		return err
	}
	if err := version.Sync(e.root, e.ver); err != nil {
		return err
	}
	if _, err := changelog.Add(ctx, e.root, e.vcs, e.ver, "", false); err != nil {
		return err
	}
	if err := changelog.Validate(e.root, e.ver); err != nil {
		return err
	}
	if err := check.AssertModuleInvariants(e.root); err != nil {
		return err
	}
	committed, err := e.vcs.CommitPRPaths(ctx, branch, "chore(release): prepare "+e.ver, releaseMetaPaths...)
	if err != nil {
		return err
	}
	if !committed {
		fmt.Printf("No release preparation changes to commit on %s.\n", branch)
	}
	if e.opts.PushBranch {
		return e.vcs.PushPRBranch(ctx, branch)
	}
	return nil
}

// Publish runs preflight, tags the release, polls proxy.golang.org, runs the
// external smoke test, and optionally creates a GitHub Release.
func Publish(ctx context.Context, root string, opts Options) error {
	e, err := newEngine(ctx, root, opts, version.ModePublish)
	if err != nil {
		return err
	}
	if !e.opts.SkipPreflight {
		if err := e.preflight(ctx); err != nil {
			return err
		}
	} else {
		if err := e.vcs.AssertCleanTree(ctx); err != nil {
			return err
		}
		if err := changelog.Validate(e.root, e.ver); err != nil {
			return err
		}
		if err := check.AssertModuleInvariants(e.root); err != nil {
			return err
		}
		if !e.opts.Resume {
			for _, tag := range repoctx.ModuleTags(e.ver) {
				if err := e.vcs.AssertTagAbsent(ctx, tag); err != nil {
					return err
				}
			}
		}
	}

	if e.opts.GitHubRelease || e.opts.PRMode {
		if err := requireGH(ctx); err != nil {
			return err
		}
	}

	tags := repoctx.ModuleTags(e.ver)
	var missing []string
	for _, tag := range tags {
		exists, err := e.vcs.TagExistsRemote(ctx, tag)
		if err != nil {
			return err
		}
		if !exists {
			missing = append(missing, tag)
		}
	}
	if len(missing) > 0 {
		if e.opts.PRMode {
			branch := e.opts.Branch
			if branch == "" {
				branch = "release/" + e.ver
			}
			sha, err := e.waitForPRMerge(ctx, branch)
			if err != nil {
				return err
			}
			if err := e.vcs.CheckoutMergedCommit(ctx, sha); err != nil {
				return err
			}
		} else {
			if err := e.vcs.AssertOnDefaultBranchAndPush(ctx); err != nil {
				return err
			}
		}
		if err := e.vcs.CreateAndPushTags(ctx, missing...); err != nil {
			return err
		}
	} else if !e.opts.Resume {
		return fmt.Errorf("remote tags %v already exist on %s (pass --resume to continue)", tags, e.vcs.Remote)
	}

	if err := e.pollProxy(ctx); err != nil {
		return err
	}
	if !e.opts.SkipSmoke {
		if err := e.smoke(ctx); err != nil {
			return err
		}
	}
	if e.opts.GitHubRelease {
		return e.githubRelease(ctx)
	}
	return nil
}

// Smoke runs an external GOWORK=off go get smoke test against proxy.golang.org.
func Smoke(ctx context.Context, root string, opts Options) error {
	e, err := newEngine(ctx, root, opts, version.ModeExisting)
	if err != nil {
		return err
	}
	return e.smoke(ctx)
}

// GitHubRelease creates a GitHub Release for ard.abcubed3.dev.
func GitHubRelease(ctx context.Context, root string, opts Options) error {
	e, err := newEngine(ctx, root, opts, version.ModePublish)
	if err != nil {
		return err
	}
	return e.githubRelease(ctx)
}

// TagList prints existing local semver tags across root and ard/.
func TagList(ctx context.Context, root string) error {
	vcs, err := repoctx.DetectVCS(root)
	if err != nil {
		return err
	}
	for _, pat := range []string{"v*", repoctx.ModuleDir + "/v*"} {
		for _, t := range vcs.ListLocalTags(ctx, pat) {
			fmt.Println(t)
		}
	}
	return nil
}

// TagAdd creates (and optionally pushes) tag(s) for mod ("all", "ard", or "root") at rev.
func TagAdd(ctx context.Context, root, mod, ver, rev string, push, auto bool) error {
	vcs, err := repoctx.DetectVCS(root)
	if err != nil {
		return err
	}
	resolved, err := version.ResolveTarget(ctx, root, vcs, version.ResolveOptions{
		Mode:     version.ModePublish,
		Explicit: ver,
		Auto:     auto,
	})
	if err != nil {
		return err
	}
	var tags []string
	switch mod {
	case "", "all":
		tags = repoctx.ModuleTags(resolved)
	case "ard":
		tags = []string{repoctx.ModuleDir + "/" + resolved}
	case "root":
		tags = []string{resolved}
	default:
		return fmt.Errorf("invalid mod %q (expected all, ard, or root)", mod)
	}
	return vcs.SetTags(ctx, rev, push, tags...)
}

func (e *engine) preflight(ctx context.Context) error {
	fmt.Printf("=== Pre-flight checks for release %s ===\n", e.ver)
	if err := e.vcs.AssertCleanTree(ctx); err != nil {
		return err
	}
	if err := changelog.Validate(e.root, e.ver); err != nil {
		return err
	}
	if !e.opts.Resume {
		for _, tag := range repoctx.ModuleTags(e.ver) {
			if err := e.vcs.AssertTagAbsent(ctx, tag); err != nil {
				return err
			}
		}
	}
	if err := check.RunStandalone(ctx, e.root, check.StandaloneOptions{Version: e.ver}); err != nil {
		return err
	}
	return check.RunGorelease(ctx, e.root, check.GoreleaseOptions{Version: e.ver})
}

func (e *engine) pollProxy(ctx context.Context) error {
	infoURL := fmt.Sprintf("%s/%s/@v/%s.info", e.proxyURL, repoctx.ModulePath, e.ver)
	fmt.Printf("Polling Go proxy: %s\n", infoURL)
	for i := range e.pollMax {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, infoURL, nil)
		if err != nil {
			return err
		}
		resp, doErr := e.httpClient.Do(req)
		if doErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				fmt.Printf("Proxy indexed %s@%s.\n", repoctx.ModulePath, e.ver)
				return nil
			}
		}
		if i+1 < e.pollMax {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(e.pollWait):
			}
		}
	}
	return fmt.Errorf("timed out waiting for %s to return HTTP 200", infoURL)
}

func (e *engine) smoke(ctx context.Context) error {
	tmpDir, err := os.MkdirTemp("", "ard-smoke-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	modCache := filepath.Join(tmpDir, "gomodcache")
	if err := os.MkdirAll(modCache, 0o750); err != nil {
		return err
	}
	consumerDir := filepath.Join(tmpDir, "consumer")
	if err := os.MkdirAll(consumerDir, 0o750); err != nil {
		return err
	}
	goMod := fmt.Sprintf("module example.com/ard-smoke\n\ngo %s\n", e.goVersion)
	if err := os.WriteFile(filepath.Join(consumerDir, "go.mod"), []byte(goMod), 0o600); err != nil {
		return err
	}
	env := repoctx.MergeEnv(map[string]string{
		"GOWORK":     "off",
		"GOPROXY":    e.proxyURL + ",direct",
		"GOMODCACHE": modCache,
		"GOFLAGS":    "-modcacherw",
	})
	fmt.Printf("=== External smoke test: go get %s@%s ===\n", repoctx.ModulePath, e.ver)
	return repoctx.Run(ctx, consumerDir, env, e.goBin, "get", repoctx.ModulePath+"@"+e.ver)
}

func (e *engine) githubRelease(ctx context.Context) error {
	if err := requireGH(ctx); err != nil {
		return err
	}
	notes, err := changelog.ExtractNotes(e.root, e.ver, true)
	if err != nil {
		return err
	}
	notesFile, err := os.CreateTemp("", "ard-release-notes-*.md")
	if err != nil {
		return err
	}
	notesPath := notesFile.Name()
	defer func() { _ = os.Remove(notesPath) }()
	if _, err := notesFile.WriteString(notes); err != nil {
		_ = notesFile.Close()
		return err
	}
	if err := notesFile.Close(); err != nil {
		return err
	}

	args := []string{"release", "create", e.ver, "--title", "ard.abcubed3.dev " + e.ver, "--notes-file", notesPath}
	if e.opts.Draft {
		args = append(args, "--draft")
	}
	if e.opts.Prerelease {
		args = append(args, "--prerelease")
	}
	return repoctx.Run(ctx, e.root, nil, "gh", args...)
}

func (e *engine) waitForPRMerge(ctx context.Context, branch string) (string, error) {
	fmt.Printf("Waiting for PR on branch %s to merge...\n", branch)
	for i := range e.prPollMax {
		out, err := repoctx.Output(ctx, e.root, nil, "gh", "pr", "list", "--state", "merged", "--head", branch, "--json", "mergeCommit", "--limit", "1")
		if err == nil {
			var prs []struct {
				MergeCommit struct {
					OID string `json:"oid"`
				} `json:"mergeCommit"`
			}
			if json.Unmarshal([]byte(out), &prs) == nil && len(prs) > 0 && prs[0].MergeCommit.OID != "" {
				return prs[0].MergeCommit.OID, nil
			}
		}
		if i+1 < e.prPollMax {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(e.prPollWait):
			}
		}
	}
	return "", fmt.Errorf("timed out waiting for PR on branch %s to merge", branch)
}

func requireGH(ctx context.Context) error {
	if _, err := exec.LookPath("gh"); err != nil {
		return errors.New("gh CLI not found on PATH (required for --pr-mode / --github-release)")
	}
	_, err := repoctx.Output(ctx, "", nil, "gh", "--version")
	return err
}

func envInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}
