package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ard.abcubed3.dev"
)

func sampleCanonicalManifest(t *testing.T, domain string) []byte {
	t.Helper()
	raw, err := ard.MarshalCanonical(ard.Manifest{
		SpecVersion: ard.SpecVersion,
		Entries: []ard.Entry{
			{
				Identifier:            "urn:air:" + domain + ":commerce/espresso:agent",
				DisplayName:           "Veloce Espresso",
				Type:                  ard.MediaTypeMCPServerCard,
				URL:                   "https://" + domain + ard.WellKnownMCPServerCardPath,
				RepresentativeQueries: []string{"buy espresso beans", "order coffee"},
			},
		},
	})
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	return raw
}

func TestRun_UsageAndUnknownCommand(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "no args", args: nil},
		{name: "unknown command", args: []string{"bogus"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), tc.args, &stdout, &stderr)
			if code != 2 {
				t.Fatalf("got exit code %d, want 2 (stderr=%q)", code, stderr.String())
			}
			if !strings.Contains(stderr.String(), "ard validate") {
				t.Fatalf("expected usage text in stderr, got %q", stderr.String())
			}
		})
	}
}

func TestRun_Validate(t *testing.T) {
	t.Run("missing arg", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"validate"}, &stdout, &stderr); code != 2 {
			t.Fatalf("got exit code %d, want 2", code)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		path := filepath.Join(t.TempDir(), "does-not-exist.json")
		if code := run(context.Background(), []string{"validate", path}, &stdout, &stderr); code != 1 {
			t.Fatalf("got exit code %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "error:") {
			t.Fatalf("expected error output, got %q", stderr.String())
		}
	})

	t.Run("valid manifest", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "manifest.json")
		if err := os.WriteFile(path, sampleCanonicalManifest(t, "veloce.example"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"validate", path}, &stdout, &stderr); code != 0 {
			t.Fatalf("got exit code %d, want 0 (stderr=%q, stdout=%q)", code, stderr.String(), stdout.String())
		}
		var rep ard.ConformanceReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal report: %v (raw=%q)", err, stdout.String())
		}
		if !rep.Valid {
			t.Fatalf("expected valid=true, got %+v", rep)
		}
	})

	t.Run("invalid manifest", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "invalid.json")
		if err := os.WriteFile(path, []byte(`{"entries":[{"displayName":"missing fields"}]}`), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"validate", path}, &stdout, &stderr); code != 1 {
			t.Fatalf("got exit code %d, want 1 (stdout=%q)", code, stdout.String())
		}
		var rep ard.ConformanceReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal report: %v (raw=%q)", err, stdout.String())
		}
		if rep.Valid {
			t.Fatalf("expected valid=false, got %+v", rep)
		}
	})
}

func TestRun_Preflight(t *testing.T) {
	t.Run("missing arg", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"preflight"}, &stdout, &stderr); code != 2 {
			t.Fatalf("got exit code %d, want 2", code)
		}
	})

	t.Run("default blocks loopback SSRF", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"preflight", "127.0.0.1"}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("got exit code %d, want 1 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stderr.String(), "error:") {
			t.Fatalf("expected error in stderr, got %q", stderr.String())
		}
	})

	t.Run("happy path with test server", func(t *testing.T) {
		manifest := sampleCanonicalManifest(t, "veloce.example")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case ard.WellKnownAICatalogPath, ard.WellKnownARDPath:
				w.Header().Set("Content-Type", ard.MediaTypeAICatalog)
				_, _ = w.Write(manifest)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		deps := cliDeps{
			preflightOpts: ard.PreflightOptions{
				HTTPClient:    srv.Client(),
				AllowLoopback: true,
				BaseURL:       srv.URL,
				TXTLookup: func(context.Context, string) ([]string, error) {
					return nil, nil
				},
			},
		}
		code := runWithDeps(context.Background(), []string{"preflight", "veloce.example"}, &stdout, &stderr, deps)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0 (stderr=%q)", code, stderr.String())
		}
		var rep ard.DomainPreflightReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal report: %v (raw=%q)", err, stdout.String())
		}
		if rep.ReadinessScore <= 0 || rep.Grade == "" {
			t.Fatalf("expected positive readiness score and grade, got score=%d grade=%q", rep.ReadinessScore, rep.Grade)
		}
	})
}

func TestRun_Crawl(t *testing.T) {
	t.Run("missing arg", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"crawl"}, &stdout, &stderr); code != 2 {
			t.Fatalf("got exit code %d, want 2", code)
		}
	})

	t.Run("default blocks loopback SSRF", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"crawl", "127.0.0.1"}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("got exit code %d, want 1 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stderr.String(), "error:") {
			t.Fatalf("expected error in stderr, got %q", stderr.String())
		}
	})

	t.Run("happy path with test server", func(t *testing.T) {
		manifest := sampleCanonicalManifest(t, "127.0.0.1")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case ard.WellKnownAICatalogPath, ard.WellKnownARDPath:
				w.Header().Set("Content-Type", ard.MediaTypeAICatalog)
				_, _ = w.Write(manifest)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		deps := cliDeps{
			crawlerCfg: ard.CrawlerConfig{
				HTTPClient:    srv.Client(),
				AllowLoopback: true,
				BaseURL:       srv.URL,
				TXTLookup: func(context.Context, string) ([]string, error) {
					return nil, nil
				},
			},
		}
		code := runWithDeps(context.Background(), []string{"crawl", "127.0.0.1"}, &stdout, &stderr, deps)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0 (stderr=%q)", code, stderr.String())
		}
		var res ard.CrawlResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal crawl result: %v (raw=%q)", err, stdout.String())
		}
		if len(res.Entries) != 1 {
			t.Fatalf("got %d entries, want 1", len(res.Entries))
		}
		if res.Entries[0].Entry.Identifier != "urn:air:127.0.0.1:commerce/espresso:agent" {
			t.Fatalf("unexpected entry identifier: %q", res.Entries[0].Entry.Identifier)
		}
	})
}

func TestRun_Search(t *testing.T) {
	t.Run("missing registry or query", func(t *testing.T) {
		for _, args := range [][]string{
			{"search"},
			{"search", "--registry", "http://127.0.0.1:9999/search"},
			{"search", "espresso"},
		} {
			var stdout, stderr bytes.Buffer
			if code := run(context.Background(), args, &stdout, &stderr); code != 2 {
				t.Fatalf("args=%v: got exit code %d, want 2", args, code)
			}
		}
	})

	t.Run("bad flag", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"search", "--no-such-flag"}, &stdout, &stderr); code != 2 {
			t.Fatalf("got exit code %d, want 2", code)
		}
	})

	t.Run("happy path posts expected payload", func(t *testing.T) {
		var gotReq ard.SearchRequest
		var gotMethod, gotCT string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			gotCT = r.Header.Get("Content-Type")
			if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"results":[]}`))
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{
			"search",
			"--registry", srv.URL + "/search",
			"--federation", "referrals",
			"--page-size", "5",
			"espresso", "beans",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0 (stderr=%q)", code, stderr.String())
		}
		if gotMethod != http.MethodPost {
			t.Fatalf("got method %s, want POST", gotMethod)
		}
		if gotCT != "application/json" {
			t.Fatalf("got Content-Type %q, want application/json", gotCT)
		}
		if gotReq.Query.Text != "espresso beans" {
			t.Fatalf("got query.text %q, want %q", gotReq.Query.Text, "espresso beans")
		}
		if gotReq.Federation != "referrals" {
			t.Fatalf("got federation %q, want %q", gotReq.Federation, "referrals")
		}
		if gotReq.PageSize != 5 {
			t.Fatalf("got pageSize %d, want 5", gotReq.PageSize)
		}
		if !strings.Contains(stdout.String(), `"results"`) {
			t.Fatalf("expected results JSON in stdout, got %q", stdout.String())
		}
	})

	t.Run("server error returns exit 1", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"error":"boom"}`, http.StatusInternalServerError)
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{
			"search",
			"--registry", srv.URL + "/search",
			"espresso",
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("got exit code %d, want 1 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
		}
	})
}
