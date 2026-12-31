# tools — Repository Build, Verification, and Release CLI

Zero-dependency Go module (`github.com/abcubed3/ard/tools`) consolidating repository verification, versioning, changelog, tagging, and release tasks for `ard.abcubed3.dev`.

## Usage

Run from anywhere inside the repository:

```sh
go run ./tools/cmd/repo <group> <command> [flags] [args]
```

| Group | Subcommands | Purpose |
| --- | --- | --- |
| `version` | `show`, `next`, `sync` | Inspect active/next SemVer version and synchronize version references |
| `changelog` | `add` | Generate or preview a new `CHANGELOG.md` release section |
| `tag` | `list`, `add` | List or create root and `ard/` submodule release tags |
| `check` | `changelog`, `standalone`, `gorelease`, `fuzz` | Validate changelog format, standalone `GOWORK=off` isolation/docs/LICENSE invariants, API compatibility, and fuzz targets |
| `release` | `prepare`, `preflight`, `prepare-pr`, `publish`, `smoke`, `notes`, `github-release` | End-to-end release preparation, verification, tagging, and GitHub Release notes/publishing |

Run `go run ./tools/cmd/repo <group> --help` for group-specific flags.

## Packages

| Package | Responsibility |
| --- | --- |
| [`cmd/repo`](./cmd/repo/) | CLI entrypoint, flag reordering, and subcommand dispatch |
| [`internal/changelog`](./internal/changelog/) | `CHANGELOG.md` validation, release-note extraction, and section insertion |
| [`internal/check`](./internal/check/) | Standalone module verification, `gorelease` checks, and fuzz target runner |
| [`internal/doccheck`](./internal/doccheck/) | GoDoc `Example*` coverage, `doc.go` bracketed links, and README reference checks |
| [`internal/mkproxy`](./internal/mkproxy/) | Ephemeral local file-based `GOPROXY` `@v` archive builder |
| [`internal/release`](./internal/release/) | Release preparation, tagging, proxy smoke tests, and GitHub Release helpers |
| [`internal/repoctx`](./internal/repoctx/) | Shared repository metadata, VCS detection (`jj`/`git`), and SemVer helpers |
| [`internal/version`](./internal/version/) | Version derivation and synchronization across repository files |
