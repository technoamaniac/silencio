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

// RequestURL returns the full https URL of req, taking the host from the Host header as a server receives it.
func RequestURL(req *http.Request) string {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}

	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}

	return "https://" + strings.ToLower(strings.TrimSuffix(host, ".")) + req.URL.RequestURI()
}
