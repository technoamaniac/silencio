package webui

import (
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/technoamaniac/silencio/internal/certauthority"
	"github.com/technoamaniac/silencio/internal/iprange"
)

// fixture is a Server whose API answers 200 to everything.
type fixture struct {
	*Server
	root *x509.Certificate
}

// newFixture returns a fixture with a new root certificate.
func newFixture(t *testing.T) *fixture {
	t.Helper()

	ca, err := certauthority.LoadOrCreate(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}

	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	return &fixture{Server: New(&Config{Root: ca.Root(), CheckHost: "check.silencio.internal", API: api, Log: slog.New(slog.DiscardHandler)}), root: ca.Root()}
}

// request sends method and path as a browser on the local network would, addressing the server by IP.
func (f *fixture) request(method, path, body string, _ *http.Cookie) *http.Response {
	req := httptest.NewRequest(method, "http://192.168.1.2"+path, strings.NewReader(body))
	w := httptest.NewRecorder()
	f.ServeHTTP(w, req)

	return w.Result()
}

func TestRootDownloadIsTheDERCertificate(t *testing.T) {
	f := newFixture(t)
	resp := f.request("GET", "/ca.crt", "", nil)
	body, _ := io.ReadAll(resp.Body)

	if resp.Header.Get("Content-Type") != "application/x-x509-ca-cert" {
		t.Errorf("Content-Type = %q, want application/x-x509-ca-cert so phones offer to install it", resp.Header.Get("Content-Type"))
	}

	if cert, err := x509.ParseCertificate(body); err != nil || !cert.Equal(f.root) {
		t.Errorf("download is not the root certificate: %v", err)
	}
}

func TestSetupPage(t *testing.T) {
	page := newFixture(t).request("GET", "/setup/", "", nil)
	body, _ := io.ReadAll(page.Body)
	if page.StatusCode != http.StatusOK || !strings.Contains(string(body), `href="/ca.crt"`) {
		t.Errorf("GET /setup/ = %d, want the setup page linking the certificate", page.StatusCode)
	}

	if !strings.Contains(page.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Errorf("Content-Security-Policy = %q, want same-origin only", page.Header.Get("Content-Security-Policy"))
	}
}

// TestPagesLoadTheirFiles guards the CSP: every page links files that exist and has no inline script or style.
func TestPagesLoadTheirFiles(t *testing.T) {
	f := newFixture(t)
	linked := regexp.MustCompile(`(?:src|href)="(/[^"#]*)"`)
	inline := regexp.MustCompile(`<script>|<script [^>]*>\s*[^<\s]|\sstyle=|<style`)
	for _, path := range []string{"/", "/overview/", "/live/", "/devices/", "/rulesets/", "/setup/", "/signin/"} {
		t.Run(path, func(t *testing.T) {
			page := f.request("GET", path, "", nil)
			body, _ := io.ReadAll(page.Body)
			if page.StatusCode != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200", path, page.StatusCode)
			}

			if inline.Match(body) {
				t.Errorf("%s has an inline script or style, which the CSP blocks", path)
			}

			for _, match := range linked.FindAllStringSubmatch(string(body), -1) {
				if resp := f.request("GET", match[1], "", nil); resp.StatusCode != http.StatusOK {
					t.Errorf("%s links %s, which answers %d", path, match[1], resp.StatusCode)
				}
			}
		})
	}
}

func TestRejectsRequestsAddressedByName(t *testing.T) {
	f := newFixture(t)
	for host, want := range map[string]int{
		"rebind.example.net": http.StatusMisdirectedRequest, "rebind.example.net:80": http.StatusMisdirectedRequest,
		"localhost:8080": http.StatusOK, "[::1]:80": http.StatusOK, "192.168.1.2": http.StatusOK,
	} {
		req := httptest.NewRequest("GET", "/api/status", nil)
		req.Host = host
		w := httptest.NewRecorder()
		f.ServeHTTP(w, req)

		if w.Code != want {
			t.Errorf("request for Host %s = %d, want %d (421 defeats DNS rebinding)", host, w.Code, want)
		}
	}
}

func TestNamedServerRespondsOnlyToItsNames(t *testing.T) {
	f := newFixture(t)
	named := New(&Config{Root: f.root, API: nil, Names: []string{"Silencio.Example.com"}, Log: slog.New(slog.DiscardHandler)})
	for host, want := range map[string]int{
		"silencio.example.com": http.StatusOK, "SILENCIO.example.com:443": http.StatusOK,
		"other.example.com": http.StatusMisdirectedRequest, "192.168.1.2": http.StatusMisdirectedRequest, "localhost": http.StatusMisdirectedRequest,
	} {
		req := httptest.NewRequest("GET", "/ca.crt", nil)
		req.Host = host
		w := httptest.NewRecorder()
		named.ServeHTTP(w, req)

		if w.Code != want {
			t.Errorf("request for Host %s = %d, want %d (with names set, only they are served)", host, w.Code, want)
		}
	}
}

func TestIsOrigin(t *testing.T) {
	root := newFixture(t).root
	byAddr := New(&Config{Root: root, Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.7")}, Log: slog.New(slog.DiscardHandler)})
	named := New(&Config{Root: root, Names: []string{"Silencio.Example.com"}, Log: slog.New(slog.DiscardHandler)})
	tests := []struct {
		name   string
		server *Server
		origin string
		want   bool
	}{
		{name: "local address", server: byAddr, origin: "https://192.168.1.2:8443", want: true},
		{name: "local IPv6 address", server: byAddr, origin: "https://[fd00::2]:8443", want: true},
		{name: "localhost", server: byAddr, origin: "https://localhost:8443", want: true},
		{name: "own public address", server: byAddr, origin: "https://203.0.113.7:8443", want: true},
		{name: "another public address", server: byAddr, origin: "https://198.51.100.9", want: false},
		{name: "a website", server: byAddr, origin: "https://www.example.net", want: false},
		{name: "plain HTTP", server: byAddr, origin: "http://192.168.1.2:8443", want: false},
		{name: "opaque origin", server: byAddr, origin: "null", want: false},
		{name: "no origin", server: byAddr, origin: "", want: false},
		{name: "configured name", server: named, origin: "https://SILENCIO.example.com", want: true},
		{name: "local address when names are configured", server: named, origin: "https://192.168.1.2:8443", want: false},
		{name: "other name", server: named, origin: "https://silencio.example.com.example.net", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.server.IsOrigin(tt.origin); got != tt.want {
				t.Errorf("IsOrigin(%q) = %v, want %v", tt.origin, got, tt.want)
			}
		})
	}
}

func TestClientsOutsideTheAllowedRangesAreForbidden(t *testing.T) {
	f := newFixture(t)
	f.cfg.AllowedClients = iprange.Set{netip.MustParsePrefix("10.0.0.0/8")}
	if resp := f.request("GET", "/api/status", "", nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("GET /api/status from 192.0.2.1 with only 10.0.0.0/8 allowed = %d, want 403", resp.StatusCode)
	}
}

func TestAllowedClientsAreCheckedThroughTrustedProxies(t *testing.T) {
	f := newFixture(t)
	f.cfg.AllowedClients = iprange.Set{netip.MustParsePrefix("10.0.0.0/8")}
	f.cfg.Proxies = iprange.Set{netip.MustParsePrefix("192.0.2.0/24")}
	for forwarded, want := range map[string]int{"10.0.0.9": http.StatusOK, "203.0.113.7": http.StatusForbidden} {
		req := httptest.NewRequest("GET", "http://192.168.1.2/api/status", nil)
		req.Header.Set("X-Forwarded-For", forwarded)
		w := httptest.NewRecorder()
		f.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("GET /api/status via a trusted proxy for %s = %d, want %d", forwarded, w.Code, want)
		}
	}
}
