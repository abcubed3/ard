// Tests SSRF endpoint URL validation and safe HTTP client dial/redirect enforcement.

package ard

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateEndpointURL(t *testing.T) {
	cases := []struct {
		name          string
		rawURL        string
		allowLoopback bool
		allowPrivate  bool
		wantErr       error
	}{
		{name: "empty", rawURL: "  ", wantErr: ErrInvalidConfig},
		{name: "malformed", rawURL: "://bad", wantErr: ErrInvalidConfig},
		{name: "ftp scheme", rawURL: "ftp://example.com/a", wantErr: ErrInvalidConfig},
		{name: "http public blocked", rawURL: "http://example.com/a", allowLoopback: true, wantErr: ErrSSRFBlocked},
		{name: "http localhost blocked", rawURL: "http://localhost:8080/a", wantErr: ErrSSRFBlocked},
		{name: "http localhost allowed", rawURL: "http://localhost:8080/a", allowLoopback: true},
		{name: "http sub.localhost allowed", rawURL: "http://api.localhost/a", allowLoopback: true},
		{name: "http 127.0.0.1 allowed", rawURL: "http://127.0.0.1:8080/a", allowLoopback: true},
		{name: "https public allowed", rawURL: "https://example.com/a"},
		{name: "private 10.x blocked", rawURL: "https://10.0.0.1/a", wantErr: ErrSSRFBlocked},
		{name: "private 10.x allowed", rawURL: "https://10.0.0.1/a", allowPrivate: true},
		{name: "cgnat blocked", rawURL: "https://100.64.0.1/a", wantErr: ErrSSRFBlocked},
		{name: "cgnat allowed", rawURL: "https://100.64.0.1/a", allowPrivate: true},
		{name: "ula ipv6 blocked", rawURL: "https://[fc00::1]/a", wantErr: ErrSSRFBlocked},
		{name: "ula ipv6 allowed", rawURL: "https://[fc00::1]/a", allowPrivate: true},
		{name: "metadata link-local blocked", rawURL: "https://169.254.169.254/latest", allowPrivate: true, wantErr: ErrSSRFBlocked},
		{name: "unspecified blocked", rawURL: "https://0.0.0.0/a", allowLoopback: true, allowPrivate: true, wantErr: ErrSSRFBlocked},
		{name: "multicast blocked", rawURL: "https://224.0.0.1/a", allowLoopback: true, allowPrivate: true, wantErr: ErrSSRFBlocked},
		{name: "v4-mapped loopback blocked", rawURL: "https://[::ffff:127.0.0.1]/a", wantErr: ErrSSRFBlocked},
		{name: "v4-mapped loopback allowed", rawURL: "https://[::ffff:127.0.0.1]/a", allowLoopback: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateEndpointURL(tc.rawURL, tc.allowLoopback, tc.allowPrivate)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err %v, want errors.Is(..., %v)", err, tc.wantErr)
			}
		})
	}
}

func TestNewSafeHTTPClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte("ok"))
		case "/redir-ok":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/redir-ssrf":
			http.Redirect(w, r, "https://169.254.169.254/meta", http.StatusFound)
		default:
			var n int
			if _, err := fmt.Sscanf(r.URL.Path, "/hop/%d", &n); err == nil {
				http.Redirect(w, r, fmt.Sprintf("/hop/%d", n+1), http.StatusFound)
				return
			}
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Default timeout <= 0 falls back to 10s and allows loopback when enabled.
	allowClient := NewSafeHTTPClient(0, true, false)
	resp, err := allowClient.Get(srv.URL + "/ok")
	if err != nil {
		t.Fatalf("allowed loopback GET failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got status %d, want 200", resp.StatusCode)
	}

	// Disallowed loopback is blocked at dial time.
	blockClient := NewSafeHTTPClient(0, false, false)
	if r, err := blockClient.Get(srv.URL + "/ok"); err == nil {
		_ = r.Body.Close()
		t.Fatalf("expected SSRF block on loopback GET")
	} else if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked, got %v", err)
	}

	// Redirect to allowed loopback succeeds.
	resp, err = allowClient.Get(srv.URL + "/redir-ok")
	if err != nil {
		t.Fatalf("allowed redirect failed: %v", err)
	}
	_ = resp.Body.Close()

	// Redirect to blocked metadata IP fails.
	if r, err := allowClient.Get(srv.URL + "/redir-ssrf"); err == nil {
		_ = r.Body.Close()
		t.Fatalf("expected SSRF block on redirect to metadata IP")
	} else if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on redirect, got %v", err)
	}

	// Excessive redirects (>=5) fail with ErrSSRFBlocked.
	if r, err := allowClient.Get(srv.URL + "/hop/0"); err == nil {
		_ = r.Body.Close()
		t.Fatalf("expected too many redirects error")
	} else if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on redirect loop, got %v", err)
	}
}
