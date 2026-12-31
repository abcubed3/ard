// Command repo consolidates repository verification, versioning, changelog,
// tagging, and release tasks for ard.abcubed3.dev.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/abcubed3/ard/tools/internal/changelog"
	"github.com/abcubed3/ard/tools/internal/check"
	"github.com/abcubed3/ard/tools/internal/release"
	"github.com/abcubed3/ard/tools/internal/repoctx"
	"github.com/abcubed3/ard/tools/internal/version"
)

func main() {
	os.Exit(mainExit())
}

func mainExit() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	code, err := run(ctx, os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}

func run(ctx context.Context, args []string) (int, error) {
	if len(args) < 1 {
		printRootUsage()
		return 0, nil
	}
	if isHelp(args[0]) {
		printRootUsage()
		return 0, nil
	}

	root, err := repoctx.FindRoot()
	if err != nil {
		return 1, err
	}

	switch args[0] {
	case "version":
		return runVersion(ctx, root, args[1:])
	case "changelog":
		return runChangelog(ctx, root, args[1:])
	case "tag":
		return runTag(ctx, root, args[1:])
	case "check":
		return runCheck(ctx, root, args[1:])
	case "release":
		return runRelease(ctx, root, args[1:])
	default:
		printRootUsage()
		return 2, fmt.Errorf("unknown command %q", args[0])
	}
}

func printRootUsage() {
	fmt.Println(`Usage: go run ./tools/cmd/repo <group> <command> [flags] [args]

Groups:
  version    show | next | sync
  changelog  add
  tag        list | add
  check      changelog | standalone | gorelease | fuzz
  release    prepare | preflight | prepare-pr | publish | smoke | notes | github-release

Run "<group> --help" for group commands and flags.`)
}

func runVersion(ctx context.Context, root string, args []string) (int, error) {
	const usage = "Usage: repo version <show|next|sync> [flags] [v0.x.y]"
	if len(args) < 1 {
		fmt.Println(usage)
		return 0, nil
	}
	if isHelp(args[0]) {
		fmt.Println(usage)
		return 0, nil
	}
	vcs, err := repoctx.DetectVCS(root)
	if err != nil {
		return 1, err
	}
	switch args[0] {
	case "show":
		return 0, version.Show(ctx, root, vcs, os.Stdout)
	case "next":
		fs := flag.NewFlagSet("version next", flag.ContinueOnError)
		bump := fs.String("bump", "auto", "Semver bump: auto|patch|minor|major")
		from := fs.String("from", "", "Optional starting revision/tag")
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		nextVer, _, _, err := version.Next(ctx, root, vcs, *bump, *from)
		if err != nil {
			return 1, err
		}
		fmt.Println(nextVer)
		return 0, nil
	case "sync":
		fs := flag.NewFlagSet("version sync", flag.ContinueOnError)
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		ver, err := version.ResolveExisting(ctx, root, vcs, fs.Arg(0))
		if err != nil {
			return 2, err
		}
		return 0, version.Sync(root, ver)
	default:
		return 2, fmt.Errorf("unknown version subcommand %q", args[0])
	}
}

func runChangelog(ctx context.Context, root string, args []string) (int, error) {
	const usage = "Usage: repo changelog add [--bump auto|patch|minor|major] [--auto] [--from <ref>] [--dry-run] [v0.x.y]"
	if len(args) < 1 {
		fmt.Println(usage)
		return 0, nil
	}
	if isHelp(args[0]) {
		fmt.Println(usage)
		return 0, nil
	}
	if args[0] != "add" {
		return 2, fmt.Errorf("unknown changelog subcommand %q", args[0])
	}
	fs := flag.NewFlagSet("changelog add", flag.ContinueOnError)
	from := fs.String("from", "", "Optional starting revision/tag")
	bump := fs.String("bump", "", "Semver bump: auto|patch|minor|major")
	auto := fs.Bool("auto", false, "Auto-infer version without prompting")
	dryRun := fs.Bool("dry-run", false, "Preview generated section without modifying CHANGELOG.md")
	if err := fs.Parse(reorderFlags(args[1:])); err != nil {
		return 2, err
	}
	vcs, err := repoctx.DetectVCS(root)
	if err != nil {
		return 1, err
	}
	ver, err := version.ResolveTarget(ctx, root, vcs, version.ResolveOptions{
		Mode:     version.ModeNext,
		Explicit: fs.Arg(0),
		Bump:     *bump,
		FromRef:  *from,
		Auto:     *auto,
		DryRun:   *dryRun,
	})
	if err != nil {
		return 2, err
	}
	_, err = changelog.Add(ctx, root, vcs, ver, *from, *dryRun)
	return 0, err
}

func runTag(ctx context.Context, root string, args []string) (int, error) {
	const usage = "Usage: repo tag <list|add> [flags] [v0.x.y]"
	if len(args) < 1 {
		fmt.Println(usage)
		return 0, nil
	}
	if isHelp(args[0]) {
		fmt.Println(usage)
		return 0, nil
	}
	switch args[0] {
	case "list":
		return 0, release.TagList(ctx, root)
	case "add":
		fs := flag.NewFlagSet("tag add", flag.ContinueOnError)
		mod := fs.String("mod", "all", "Target: all|ard|root")
		rev := fs.String("rev", "", "Optional revision/revset to tag")
		push := fs.Bool("push", false, "Push created tag(s) to remote")
		auto := fs.Bool("auto", false, "Accept default version without prompting")
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		return 0, release.TagAdd(ctx, root, *mod, fs.Arg(0), *rev, *push, *auto)
	default:
		return 2, fmt.Errorf("unknown tag subcommand %q", args[0])
	}
}

func runCheck(ctx context.Context, root string, args []string) (int, error) {
	const usage = "Usage: repo check <changelog|standalone|gorelease|fuzz> [flags]"
	if len(args) < 1 {
		fmt.Println(usage)
		return 0, nil
	}
	if isHelp(args[0]) {
		fmt.Println(usage)
		return 0, nil
	}
	switch args[0] {
	case "changelog":
		fs := flag.NewFlagSet("check changelog", flag.ContinueOnError)
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		vcs, err := repoctx.DetectVCS(root)
		if err != nil {
			return 1, err
		}
		ver, err := version.ResolveExisting(ctx, root, vcs, fs.Arg(0))
		if err != nil {
			return 2, err
		}
		if err := changelog.Validate(root, ver); err != nil {
			return 1, err
		}
		fmt.Printf("OK: CHANGELOG.md passed ISO date, version (%s), and docs/ link checks.\n", ver)
		return 0, nil
	case "standalone":
		fs := flag.NewFlagSet("check standalone", flag.ContinueOnError)
		writeProxy := fs.String("write-proxy-dir", "", "Write local GOPROXY archive and exit")
		ver := fs.String("version", "", "Module version override")
		checkDocs := fs.Bool("check-docs", false, "Run only README and GoDoc checks")
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		return 0, check.RunStandalone(ctx, root, check.StandaloneOptions{
			WriteProxyDir: *writeProxy,
			Version:       *ver,
			CheckDocsOnly: *checkDocs,
		})
	case "gorelease":
		fs := flag.NewFlagSet("check gorelease", flag.ContinueOnError)
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		return 0, check.RunGorelease(ctx, root, check.GoreleaseOptions{
			Version: fs.Arg(0),
		})
	case "fuzz":
		fs := flag.NewFlagSet("check fuzz", flag.ContinueOnError)
		fuzzTime := fs.String("fuzztime", "15s", "Duration or iteration budget passed to go test -fuzztime")
		listOnly := fs.Bool("list", false, "List discovered fuzz targets and exit")
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		return 0, check.RunFuzz(ctx, root, check.FuzzOptions{
			FuzzTime: *fuzzTime,
			ListOnly: *listOnly,
		})
	default:
		return 2, fmt.Errorf("unknown check subcommand %q", args[0])
	}
}

func runRelease(ctx context.Context, root string, args []string) (int, error) {
	const usage = "Usage: repo release <prepare|preflight|prepare-pr|publish|smoke|notes|github-release> [flags] [v0.x.y]"
	if len(args) < 1 {
		fmt.Println(usage)
		return 0, nil
	}
	if isHelp(args[0]) {
		fmt.Println(usage)
		return 0, nil
	}
	sub := args[0]
	fs := flag.NewFlagSet("release "+sub, flag.ContinueOnError)
	bump := fs.String("bump", "", "Semver bump for prepare: auto|patch|minor|major")
	auto := fs.Bool("auto", false, "Auto-infer/accept target version without prompting")
	yes := fs.Bool("yes", false, "Alias for --auto")
	commit := fs.Bool("commit", false, "Commit prepared release metadata")
	dryRun := fs.Bool("dry-run", false, "Preview prepare without modifying files")
	prMode := fs.Bool("pr-mode", false, "Wait for release PR merge via gh before tagging")
	branch := fs.String("branch", "", "PR branch/bookmark name")
	pushBranch := fs.Bool("push-branch", false, "Push PR branch to remote")
	resume := fs.Bool("resume", false, "Continue if remote tag already exists")
	ghRelease := fs.Bool("github-release", false, "Create GitHub Release after publish")
	withModules := fs.Bool("with-modules", false, "Prepend Published Go Module table in notes output")
	draft := fs.Bool("draft", false, "Create GitHub Release as draft")
	prerelease := fs.Bool("prerelease", false, "Mark GitHub Release as prerelease")
	skipPreflight := fs.Bool("skip-preflight", false, "Skip standalone and gorelease preflight checks")
	skipSmoke := fs.Bool("skip-smoke", false, "Skip external proxy smoke test")

	if err := fs.Parse(reorderFlags(args[1:])); err != nil {
		return 2, err
	}
	opts := release.Options{
		Version:       fs.Arg(0),
		Bump:          *bump,
		Auto:          *auto || *yes,
		Commit:        *commit,
		DryRun:        *dryRun,
		PRMode:        *prMode,
		Branch:        *branch,
		PushBranch:    *pushBranch,
		Resume:        *resume,
		GitHubRelease: *ghRelease,
		Draft:         *draft,
		Prerelease:    *prerelease,
		SkipPreflight: *skipPreflight,
		SkipSmoke:     *skipSmoke,
	}

	switch sub {
	case "prepare":
		return 0, release.Prepare(ctx, root, opts)
	case "preflight":
		return 0, release.Preflight(ctx, root, opts)
	case "prepare-pr":
		return 0, release.PreparePR(ctx, root, opts)
	case "publish":
		return 0, release.Publish(ctx, root, opts)
	case "smoke":
		return 0, release.Smoke(ctx, root, opts)
	case "notes":
		vcs, err := repoctx.DetectVCS(root)
		if err != nil {
			return 1, err
		}
		ver, err := version.ResolveExisting(ctx, root, vcs, opts.Version)
		if err != nil {
			return 2, err
		}
		notes, err := changelog.ExtractNotes(root, ver, *withModules)
		if err != nil {
			return 1, err
		}
		fmt.Print(notes)
		return 0, nil
	case "github-release":
		return 0, release.GitHubRelease(ctx, root, opts)
	default:
		return 2, errors.New("unknown release subcommand: " + sub)
	}
}

func reorderFlags(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...) //nolint:gosec // loop condition guarantees i < len(args)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && !isBoolFlagName(a) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func isBoolFlagName(flagArg string) bool {
	switch strings.TrimLeft(flagArg, "-") {
	case "dry-run", "commit", "auto", "yes", "pr-mode", "push-branch",
		"resume", "github-release", "with-modules", "draft", "prerelease",
		"skip-preflight", "skip-smoke", "check-docs", "list", "push", "help", "h":
		return true
	default:
		return false
	}
}

func isHelp(s string) bool {
	return s == "-h" || s == "--help" || s == "help"
}
