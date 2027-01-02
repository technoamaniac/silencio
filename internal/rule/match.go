package rule

import (
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/technoamaniac/silencio/internal/iprange"
)

// Match selects requests by URL pattern, HTTP method and client.
type Match struct {
	URL        *regexp.Regexp // Matched against the full URL, e.g. "https://api.example.com/v1/item?id=1".
	Host       string         // When set, URL can only match requests to this host or its subdomains, so the engine tries the rule only for those.
	Methods    []string       // Uppercase; when set, the method must be one of these.
	NotMethods []string       // Uppercase; the method must be none of these.
	Clients    ClientSet      // When set, the client must be one of these.
	NotClients ClientSet      // The client must be none of these.
}

// Client is who made a request: its address, and the hostname the network gave it in lower case, empty if it has none.
type Client struct {
	Addr netip.Addr
	Name string
}

// ClientSet lists clients by address range or hostname; its zero value is empty.
type ClientSet struct {
	Ranges iprange.Set
	Names  []string // Lower case, without a trailing dot.
}

// IsEmpty reports whether the set lists no client.
func (s ClientSet) IsEmpty() bool {
	return len(s.Ranges) == 0 && len(s.Names) == 0
}

// Has reports whether c is in a listed range or has a listed hostname, in full or as the first part of its qualified name, so "phone" matches "phone.lan".
func (s ClientSet) Has(c Client) bool {
	if s.Ranges.HasAddr(c.Addr) {
		return true
	}

	return c.Name != "" && slices.ContainsFunc(s.Names, func(name string) bool {
		return c.Name == name || strings.HasPrefix(c.Name, name+".")
	})
}

// IsMatch reports whether a request from client with this method and full URL satisfies m.
func (m Match) IsMatch(method, url string, client Client) bool {
	if len(m.Methods) > 0 && !slices.Contains(m.Methods, method) || slices.Contains(m.NotMethods, method) {
		return false
	}

	return m.HasClient(client) && m.URL.MatchString(url)
}

// HasClient reports whether m applies to requests from client.
func (m Match) HasClient(client Client) bool {
	return (m.Clients.IsEmpty() || m.Clients.Has(client)) && !m.NotClients.Has(client)
}

// RequestHost returns req's host in lower case without port or trailing dot, from the Host header as a server receives it.
func RequestHost(req *http.Request) string {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}

	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}

	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// RequestURL returns the full https URL of req, with its host as RequestHost returns it.
func RequestURL(req *http.Request) string {
	return "https://" + RequestHost(req) + req.URL.RequestURI()
}
