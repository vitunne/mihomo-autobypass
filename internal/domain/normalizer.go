package domain

import (
	"net"
	"net/url"
	"strings"
)

var multiPartTLDs = map[string]struct{}{
	"co.uk":  {},
	"org.uk": {},
	"com.au": {},
	"co.jp":  {},
	"com.br": {},
	"com.ru": {},
	"org.ru": {},
	"net.ru": {},
	"pp.ru":  {},
	"spb.ru": {},
	"msk.ru": {},
	"gov.ru": {},
	"edu.ru": {},
	"com.ua": {},
	"org.ua": {},
}

var sharedPlatformSuffixes = map[string]struct{}{
	"github.io":             {},
	"githubusercontent.com": {},
	"pages.dev":             {},
	"workers.dev":           {},
	"r2.dev":                {},
	"vercel.app":            {},
	"netlify.app":           {},
	"fly.dev":               {},
	"onrender.com":          {},
	"herokuapp.com":         {},
	"appspot.com":           {},
	"web.app":               {},
	"firebaseapp.com":       {},
	"cloudfront.net":        {},
	"amazonaws.com":         {},
	"azurewebsites.net":     {},
	"googleusercontent.com": {},
	"b-cdn.net":             {},
	"akamaized.net":         {},
	"azureedge.net":         {},
	"fastly.net":            {},
	"edgekey.net":           {},
	"edgesuite.net":         {},
}

var preserveFullHostSuffixes = []string{
	"elb.amazonaws.com",
	"s3.amazonaws.com",
	"compute.amazonaws.com",
	"execute-api.amazonaws.com",
}

// NormalizeHost parses a hostname, host:port, or URL into a canonical lowercase FQDN without trailing dot.
// Returns ("", false) for empty strings, IP addresses, single-label hostnames, or invalid DNS labels.
func NormalizeHost(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	// Strip wildcard prefix if someone enters +.example.com or *.example.com
	s = strings.TrimPrefix(s, "+.")
	s = strings.TrimPrefix(s, "*.")

	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return "", false
		}
		s = u.Host
	} else if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}

	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	} else if strings.Count(s, ":") == 1 {
		// Handle host:port where port may be empty or non-standard
		h, _, _ := strings.Cut(s, ":")
		s = h
	}
	s = strings.Trim(s, "[]")
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" || len(s) > 253 {
		return "", false
	}
	if net.ParseIP(s) != nil {
		return "", false
	}

	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, label := range labels {
		if !isValidDNSLabel(label) {
			return "", false
		}
	}
	return s, true
}

func isValidDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		isAlpha := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// RootDomain extracts the registrable root domain (eTLD+1), handling multi-part TLDs
// and preserving tenant subdomains on shared hosting/CDN platforms.
func RootDomain(host string) string {
	norm, ok := NormalizeHost(host)
	if !ok {
		return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	}
	labels := strings.Split(norm, ".")
	if len(labels) <= 2 {
		return norm
	}

	for _, suffix := range preserveFullHostSuffixes {
		if norm == suffix || strings.HasSuffix(norm, "."+suffix) {
			return norm
		}
	}

	lastTwo := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if _, shared := sharedPlatformSuffixes[lastTwo]; shared {
		if len(labels) >= 3 {
			return strings.Join(labels[len(labels)-3:], ".")
		}
		return norm
	}
	if _, multi := multiPartTLDs[lastTwo]; multi {
		if len(labels) >= 3 {
			return strings.Join(labels[len(labels)-3:], ".")
		}
		return norm
	}
	return lastTwo
}

// MatchesSuffix checks if host matches any pattern on a DNS label boundary.
// Patterns like ".local" or "local" match "printer.local" and "local";
// exact domains like "captive.apple.com" match "captive.apple.com" and "sub.captive.apple.com".
func MatchesSuffix(host string, patterns []string) bool {
	norm, ok := NormalizeHost(host)
	if !ok {
		norm = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	}
	if norm == "" {
		return false
	}
	for _, p := range patterns {
		pat := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(p)), ".")
		pat = strings.TrimPrefix(pat, "+.")
		pat = strings.TrimPrefix(pat, "*.")
		pat = strings.TrimPrefix(pat, ".")
		if pat == "" {
			continue
		}
		if norm == pat || strings.HasSuffix(norm, "."+pat) {
			return true
		}
	}
	return false
}

// FormatRuleEntry formats a domain for Mihomo domain rule-provider syntax ("+.domain").
func FormatRuleEntry(dom string) string {
	norm, ok := NormalizeHost(dom)
	if !ok {
		norm = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(dom)), ".")
	}
	return "+." + norm
}
