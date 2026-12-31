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

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	ctx := context.Background()
	switch os.Args[1] {
	case "validate":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: ard validate <manifest.json>")
			os.Exit(2)
		}
		raw, err := os.ReadFile(filepath.Clean(os.Args[2])) //nolint:gosec // CLI reads user-specified manifest path
		if err != nil {
			fatal(err)
		}
		rep := ard.ValidateManifest(raw)
		printJSON(rep)
		if !rep.Valid {
			os.Exit(1)
		}
	case "preflight":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: ard preflight <domain>")
			os.Exit(2)
		}
		rep, err := ard.PreflightDomain(ctx, os.Args[2], ard.PreflightOptions{})
		if err != nil {
			fatal(err)
		}
		printJSON(rep)
	case "crawl":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: ard crawl <domain>")
			os.Exit(2)
		}
		c := ard.NewCrawler(ard.CrawlerConfig{})
		res, err := c.CrawlDomain(ctx, os.Args[2], "")
		if err != nil {
			fatal(err)
		}
		printJSON(res)
	case "search":
		fs := flag.NewFlagSet("search", flag.ExitOnError)
		regURL := fs.String("registry", "", "ARD registry /search endpoint URL")
		fed := fs.String("federation", "auto", "federation mode (auto|referrals|none)")
		pageSize := fs.Int("page-size", 10, "max results")
		_ = fs.Parse(os.Args[2:])
		query := strings.TrimSpace(strings.Join(fs.Args(), " "))
		if *regURL == "" || query == "" {
			fmt.Fprintln(os.Stderr, "usage: ard search --registry <url> <query>")
			os.Exit(2)
		}
		body, _ := json.Marshal(ard.SearchRequest{
			Query:      ard.QueryModel{Text: query},
			Federation: *fed,
			PageSize:   *pageSize,
		})
		client := ard.NewSafeHTTPClient(10*time.Second, true, false)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, *regURL, bytes.NewReader(body))
		if err != nil {
			fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fatal(err)
		}
		out, _ := io.ReadAll(io.LimitReader(resp.Body, ard.MaxManifestBytes))
		_ = resp.Body.Close()
		fmt.Println(string(out))
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "ard — Agentic Resource Discovery (ARD v1.0) CLI")
	fmt.Fprintln(os.Stderr, "Commands:")
	fmt.Fprintln(os.Stderr, "  ard validate <manifest.json>")
	fmt.Fprintln(os.Stderr, "  ard preflight <domain>")
	fmt.Fprintln(os.Stderr, "  ard crawl <domain>")
	fmt.Fprintln(os.Stderr, "  ard search --registry <url> [--federation auto|referrals|none] <query>")
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}
