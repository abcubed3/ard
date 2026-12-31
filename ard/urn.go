package ard

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

const urnAIRPrefix = "urn:air:"

// NormalizePublisherHost extracts and normalizes the hostname portion of a URL
// or bare host into a lowercase ASCII A-label domain (without scheme, path, port,
// or trailing dot).
func NormalizePublisherHost(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("ard: publisher host is empty")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("ard: parsing host URL %q: %w", raw, err)
		}
		s = u.Hostname()
	} else {
		if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
			s = s[:idx]
		}
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		}
	}
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" {
		return "", fmt.Errorf("ard: publisher host is empty")
	}
	if s == "localhost" || net.ParseIP(s) != nil {
		return s, nil
	}
	if isValidASCIIDomain(s) {
		return s, nil
	}
	return "", fmt.Errorf("ard: invalid publisher host %q", raw)
}

func isValidASCIIDomain(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		for i := range len(lbl) {
			c := lbl[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
				continue
			}
			if c == '-' && i > 0 && i < len(lbl)-1 {
				continue
			}
			return false
		}
	}
	return true
}

// BuildURN constructs a strict ARD Appendix C domain-anchored identifier:
// urn:air:<publisher>:<name>[:<kind>].
func BuildURN(publisherHost, name, kind string) (string, error) {
	pub, err := NormalizePublisherHost(publisherHost)
	if err != nil {
		return "", err
	}
	if strings.Contains(pub, ":") {
		return "", fmt.Errorf("ard: publisher %q must not contain colons", pub)
	}
	n := strings.Trim(strings.TrimSpace(name), "/")
	if n == "" {
		return "", fmt.Errorf("ard: URN name component is required")
	}
	if strings.Contains(n, ":") {
		return "", fmt.Errorf("ard: URN name %q must not contain colons (use '/' for hierarchy)", n)
	}
	k := strings.TrimSpace(kind)
	if strings.Contains(k, ":") {
		return "", fmt.Errorf("ard: URN kind %q must not contain colons", k)
	}
	if k == "" {
		return urnAIRPrefix + pub + ":" + n, nil
	}
	return urnAIRPrefix + pub + ":" + n + ":" + k, nil
}

// ParseURN parses an ARD Appendix C identifier strictly (case-sensitive prefix,
// 2 or 3 colon-delimited components after urn:air:).
func ParseURN(identifier string) (publisher, name, kind string, ok bool) {
	if !strings.HasPrefix(identifier, urnAIRPrefix) {
		return "", "", "", false
	}
	rest := strings.TrimPrefix(identifier, urnAIRPrefix)
	parts := strings.Split(rest, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return "", "", "", false
	}
	if parts[0] == "" || parts[1] == "" {
		return "", "", "", false
	}
	if len(parts) == 3 {
		if parts[2] == "" {
			return "", "", "", false
		}
		return parts[0], parts[1], parts[2], true
	}
	return parts[0], parts[1], "", true
}

// DIDWebFromHost returns the canonical did:web:<domain> URI for host.
func DIDWebFromHost(host string) (string, error) {
	norm, err := NormalizePublisherHost(host)
	if err != nil {
		return "", err
	}
	return "did:web:" + norm, nil
}

// ContributorMatchesPublisher enforces ARD §4.5.1 exact lowercase ASCII A-label
// authority binding. Subdomains do NOT align with their parent apex domain.
func ContributorMatchesPublisher(contributorURI, publisherDomain string) bool {
	pubHost, err := NormalizePublisherHost(publisherDomain)
	if err != nil || pubHost == "" {
		return false
	}
	contrib := strings.TrimSpace(contributorURI)
	if contrib == "" {
		return false
	}

	var contribHost string
	switch {
	case strings.HasPrefix(contrib, "did:web:"):
		rest := strings.TrimPrefix(contrib, "did:web:")
		hostPart, _, _ := strings.Cut(rest, ":")
		if decoded, err := url.PathUnescape(hostPart); err == nil {
			hostPart = decoded
		}
		contribHost = hostPart
	case strings.HasPrefix(strings.ToLower(contrib), "spiffe://"):
		u, err := url.Parse(contrib)
		if err != nil {
			return false
		}
		contribHost = u.Hostname()
	case strings.HasPrefix(strings.ToLower(contrib), "https://") || strings.HasPrefix(strings.ToLower(contrib), "http://"):
		u, err := url.Parse(contrib)
		if err != nil {
			return false
		}
		contribHost = u.Hostname()
	default:
		return false
	}

	normContrib, err := NormalizePublisherHost(contribHost)
	if err != nil || normContrib == "" {
		return false
	}
	// Exact lowercase ASCII A-label equality (no suffix / subdomain matching).
	return normContrib == pubHost
}
