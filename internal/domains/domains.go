// Package domains matches host names against domains and holds the set of domains silencio owns.
package domains

import (
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// IsSameOrSubdomain reports whether host equals domain or is one of its subdomains, ignoring case and trailing dots.
func IsSameOrSubdomain(host, domain string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")

	return host == domain || strings.HasSuffix(host, "."+domain)
}

// Registrable returns the domain under which host's owner registered it, such as example.co.uk for www.example.co.uk, and false when host is itself a public suffix such as co.uk.
func Registrable(host string) (string, bool) {
	domain, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimSuffix(strings.ToLower(host), "."))

	return domain, err == nil
}

// Set is an immutable set of domains where each entry also covers its subdomains; it is safe for concurrent use.
type Set struct {
	domains []string // Sorted, without entries another entry covers.
	index   map[string]struct{}
}

// NewSet builds a Set from domain names, normalizing case and trailing dots and dropping names another entry already covers.
func NewSet(names []string) *Set {
	all := make(map[string]struct{}, len(names))
	for _, n := range names {
		all[strings.TrimSuffix(strings.ToLower(n), ".")] = struct{}{}
	}

	s := &Set{index: make(map[string]struct{}, len(all))}
	for name := range all {
		if !coveredByParent(all, name) {
			s.domains = append(s.domains, name)
			s.index[name] = struct{}{}
		}
	}

	slices.Sort(s.domains)

	return s
}

// Contains reports whether name is in the set or is a subdomain of an entry; a nil Set contains nothing.
func (s *Set) Contains(name string) bool {
	if s == nil {
		return false
	}

	name = strings.TrimSuffix(strings.ToLower(name), ".")
	_, found := s.index[name]

	return found || coveredByParent(s.index, name)
}

// Covering returns the entry that makes name part of the set: name itself or its nearest parent in the set.
func (s *Set) Covering(name string) (string, bool) {
	if s == nil {
		return "", false
	}

	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for {
		if _, ok := s.index[name]; ok {
			return name, true
		}

		_, rest, found := strings.Cut(name, ".")
		if !found {
			return "", false
		}

		name = rest
	}
}

// coveredByParent reports whether any parent domain of name, such as example.com for a.b.example.com, is in set.
func coveredByParent(set map[string]struct{}, name string) bool {
	for {
		_, rest, found := strings.Cut(name, ".")
		if !found {
			return false
		}

		if _, ok := set[rest]; ok {
			return true
		}

		name = rest
	}
}

// Len returns how many domains are in the set.
func (s *Set) Len() int {
	return len(s.domains)
}

// List returns the fewest domains that cover the set, sorted, e.g. as the zones a resolver should forward.
func (s *Set) List() []string {
	return slices.Clone(s.domains)
}
