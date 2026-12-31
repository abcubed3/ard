package ard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var (
	// ErrInvalidConfig indicates a malformed or unsupported endpoint URL.
	ErrInvalidConfig = errors.New("ard: invalid config")
	// ErrSSRFBlocked indicates an endpoint URL resolved to a disallowed scheme or IP range.
	ErrSSRFBlocked = errors.New("ard: SSRF protection blocked request")

	metadataPrefix = netip.MustParsePrefix("169.254.0.0/16")
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	ulaPrefix      = netip.MustParsePrefix("fc00::/7")
)

// ValidateEndpointURL enforces scheme and IP SSRF rules before dialing an external URL.
func ValidateEndpointURL(rawURL string, allowLoopback, allowPrivate bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: URL is required", ErrInvalidConfig)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("%w: invalid URL %q", ErrInvalidConfig, rawURL)
	}

	host := strings.ToLower(parsed.Hostname())
	isLoopbackHost := host == "localhost" || strings.HasSuffix(host, ".localhost")
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if addr.IsLoopback() {
			isLoopbackHost = true
		}
		if err := validateIPAddr(addr, allowLoopback, allowPrivate); err != nil {
			return nil, err
		}
	}

	switch strings.ToLower(parsed.Scheme) {
	case "https":
		// Allowed (subject to IP checks above and at dial time).
	case "http":
		if !allowLoopback || !isLoopbackHost {
			return nil, fmt.Errorf("%w: https scheme is required for %q", ErrSSRFBlocked, parsed.Host)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported URL scheme %q", ErrInvalidConfig, parsed.Scheme)
	}
	return parsed, nil
}

func validateIPAddr(addr netip.Addr, allowLoopback, allowPrivate bool) error {
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("%w: disallowed IP address %s", ErrSSRFBlocked, addr)
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || metadataPrefix.Contains(addr) {
		return fmt.Errorf("%w: link-local/metadata IP %s is blocked", ErrSSRFBlocked, addr)
	}
	if addr.IsLoopback() {
		if !allowLoopback {
			return fmt.Errorf("%w: loopback IP %s is blocked", ErrSSRFBlocked, addr)
		}
		return nil
	}
	if addr.IsPrivate() || ulaPrefix.Contains(addr) || cgnatPrefix.Contains(addr) {
		if !allowPrivate {
			return fmt.Errorf("%w: private IP %s is blocked", ErrSSRFBlocked, addr)
		}
	}
	return nil
}

// NewSafeHTTPClient builds an HTTP client that re-validates DNS-resolved IPs and redirects
// against SSRF rules on every outbound request.
func NewSafeHTTPClient(timeout time.Duration, allowLoopback, allowPrivate bool) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: min(timeout, 5*time.Second), KeepAlive: 30 * time.Second}
	resolver := net.DefaultResolver

	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     60 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
				if err := validateIPAddr(addr, allowLoopback, allowPrivate); err != nil {
					return nil, err
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), port))
			}
			ips, err := resolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("%w: no IP resolved for %q", ErrSSRFBlocked, host)
			}
			for _, ip := range ips {
				if err := validateIPAddr(ip, allowLoopback, allowPrivate); err != nil {
					return nil, err
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("%w: too many redirects", ErrSSRFBlocked)
			}
			_, err := ValidateEndpointURL(req.URL.String(), allowLoopback, allowPrivate)
			return err
		},
	}
}
