// Command ard provides a zero-dependency CLI for validating ARD v1.0 manifests,
// running domain readiness preflights, crawling ARD catalogs, and searching registries.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ard.abcubed3.dev"
)

// cliDeps injects optional overrides for preflight and crawler commands in tests.
type cliDeps struct {
	preflightOpts ard.PreflightOptions
	crawlerCfg    ard.CrawlerConfig
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the ard CLI with default production dependencies and returns an exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runWithDeps(ctx, args, stdout, stderr, cliDeps{})
}

// runWithDeps dispatches ard subcommands writing output to stdout/stderr using deps.
func runWithDeps(ctx context.Context, args []string, stdout, stderr io.Writer, deps cliDeps) int {
	if len(args) < 1 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "validate":
		if len(args) < 2 {
			_, _ = fmt.Fprintln(stderr, "usage: ard validate <manifest.json>")
			return 2
		}
		raw, err := os.ReadFile(filepath.Clean(args[1])) //nolint:gosec // CLI reads user-specified manifest path
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		rep := ard.ValidateManifest(raw)
		printJSON(stdout, rep)
		if !rep.Valid {
			return 1
		}
		return 0
	case "preflight":
		if len(args) < 2 {
			_, _ = fmt.Fprintln(stderr, "usage: ard preflight <domain>")
			return 2
		}
		rep, err := ard.PreflightDomain(ctx, args[1], deps.preflightOpts)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		printJSON(stdout, rep)
		return 0
	case "crawl":
		if len(args) < 2 {
			_, _ = fmt.Fprintln(stderr, "usage: ard crawl <domain>")
			return 2
		}
		c := ard.NewCrawler(deps.crawlerCfg)
		res, err := c.CrawlDomain(ctx, args[1], "")
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		printJSON(stdout, res)
		return 0
	case "search":
		fs := flag.NewFlagSet("search", flag.ContinueOnError)
		fs.SetOutput(stderr)
		regURL := fs.String("registry", "", "ARD registry /search endpoint URL")
		fed := fs.String("federation", "auto", "federation mode (auto|referrals|none)")
		pageSize := fs.Int("page-size", 10, "max results")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		query := strings.TrimSpace(strings.Join(fs.Args(), " "))
		if *regURL == "" || query == "" {
			_, _ = fmt.Fprintln(stderr, "usage: ard search --registry <url> <query>")
			return 2
		}
		body, _ := json.Marshal(ard.SearchRequest{
			Query:      ard.QueryModel{Text: query},
			Federation: *fed,
			PageSize:   *pageSize,
		})
		client := ard.NewSafeHTTPClient(10*time.Second, true, false)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, *regURL, bytes.NewReader(body))
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		out, _ := io.ReadAll(io.LimitReader(resp.Body, ard.MaxManifestBytes))
		_ = resp.Body.Close()
		_, _ = fmt.Fprintln(stdout, string(out))
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return 1
		}
		return 0
	default:
		usage(stderr)
		return 2
	}
}

// usage writes the top-level ard CLI command summary to w.
func usage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "ard — Agentic Resource Discovery (ARD v1.0) CLI")
	_, _ = fmt.Fprintln(w, "Commands:")
	_, _ = fmt.Fprintln(w, "  ard validate <manifest.json>")
	_, _ = fmt.Fprintln(w, "  ard preflight <domain>")
	_, _ = fmt.Fprintln(w, "  ard crawl <domain>")
	_, _ = fmt.Fprintln(w, "  ard search --registry <url> [--federation auto|referrals|none] <query>")
}

// printJSON encodes v as indented JSON to w.
func printJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
