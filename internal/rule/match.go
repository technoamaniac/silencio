package rule

import (
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// Match selects requests by URL pattern and HTTP method.
type Match struct {
	URL        *regexp.Regexp // Matched against the full URL, e.g. "https://api.example.com/v1/item?id=1".
	Host       string         // When set, URL can only match requests to this host or its subdomains, so the engine tries the rule only for those.
	Methods    []string       // Uppercase; when set, the method must be one of these.
	NotMethods []string       // Uppercase; the method must be none of these.
}

// Matches reports whether a request with this method and full URL satisfies m.
func (m Match) Matches(method, url string) bool {
	if len(m.Methods) > 0 && !slices.Contains(m.Methods, method) || slices.Contains(m.NotMethods, method) {
		return false
	}

	return m.URL.MatchString(url)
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
