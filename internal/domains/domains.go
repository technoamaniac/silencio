// Package domains matches host names against domains and holds the set of domains silencio owns.
package domains

import (
	"slices"
	"strings"
)

// IsSameOrSubdomain reports whether host equals domain or is one of its subdomains, ignoring case and trailing dots.
func IsSameOrSubdomain(host, domain string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")

	return host == domain || strings.HasSuffix(host, "."+domain)
}

// Set is an immutable set of domains where each entry also covers its subdomains; it is safe for concurrent use.
type Set struct {
	domains []string
}

// NewSet builds a Set from domain names, normalizing case and trailing dots and dropping names another entry already covers.
func NewSet(names []string) *Set {
	normalized := make([]string, 0, len(names))
	for _, n := range names {
		normalized = append(normalized, strings.TrimSuffix(strings.ToLower(n), "."))
	}

	slices.Sort(normalized)
	normalized = slices.Compact(normalized)
	covered := func(name string) bool {
		return slices.ContainsFunc(normalized, func(d string) bool { return d != name && IsSameOrSubdomain(name, d) })
	}

	return &Set{domains: slices.DeleteFunc(slices.Clone(normalized), covered)}
}

// Contains reports whether name is in the set or is a subdomain of an entry; a nil Set contains nothing.
func (s *Set) Contains(name string) bool {
	if s == nil {
		return false
	}

	return slices.ContainsFunc(s.domains, func(d string) bool { return IsSameOrSubdomain(name, d) })
}

// List returns the fewest domains that cover the set, sorted, e.g. as the zones a resolver should forward.
func (s *Set) List() []string {
	return slices.Clone(s.domains)
}
