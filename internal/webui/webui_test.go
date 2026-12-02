package webui

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/certauthority"
	"github.com/technoamaniac/silencio/internal/clients"
	"github.com/technoamaniac/silencio/internal/metrics"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

const password = "correct horse"

var phone = netip.MustParseAddr("192.168.1.20")

type fakeMetrics struct{}

func (fakeMetrics) Snapshot(_ context.Context, rangeName string, _ time.Time) (metrics.Snapshot, error) {
	if rangeName != "24h" && rangeName != "7d" && rangeName != "30d" {
		return metrics.Snapshot{}, metrics.ErrRange
	}

	return metrics.Snapshot{
		Range:      rangeName,
		Buckets:    []metrics.Bucket{{Start: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), Counts: metrics.Counts{Blocked: 3, Removed: 7}}},
		Totals:     metrics.Counts{Blocked: 3, Removed: 7},
		TopHosts:   []metrics.TopHost{{Host: "ads.example.com", Count: 3}},
		TopClients: []metrics.TopClient{{IP: phone.String(), Name: "Phone", Blocked: 3}},
	}, nil
}

// fakeRoster holds one device in memory and records renames.
type fakeRoster struct{ renamed []string }

func (*fakeRoster) List() []clients.Client {
	return []clients.Client{{IP: phone, Name: "phone.lan", NameSource: clients.SourceReverseDNS, LastSeen: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC), Blocked: 3}}
}

func (f *fakeRoster) Rename(_ context.Context, ip netip.Addr, name string) error {
	f.renamed = append(f.renamed, ip.String()+" "+name)

	return nil
}

// fakePinned holds learned hosts in memory and records what was forgotten.
type fakePinned struct{ forgotten []string }

func (*fakePinned) Pinned() map[netip.Addr][]string {
	return map[netip.Addr][]string{phone: {"pinned.example.com"}}
}

func (f *fakePinned) Forget(client netip.Addr, host string) error {
	f.forgotten = append(f.forgotten, client.String()+" "+host)

	return nil
}

type fixture struct {
	*Server
	pinned *fakePinned
	roster *fakeRoster
	events *activity.Log
	root   *x509.Certificate
}

func newFixture(t *testing.T, adminPassword string) *fixture {
	t.Helper()
	ca, err := certauthority.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	rs, err := ruleset.NewLoader(nil).Load("Example", strings.NewReader("||example.com/ads^\nexample.com##.ad\n"))
	if err != nil {
		t.Fatal(err)
	}

	f := &fixture{pinned: &fakePinned{}, roster: &fakeRoster{}, events: activity.New(nil), root: ca.Root()}
	f.Server = New(Config{
		Version:       "1.2.3",
		StartedAt:     time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC),
		IP:            netip.MustParseAddr("192.168.1.2"),
		Root:          f.root,
		CheckHost:     "check.silencio.internal",
		Rules:         fakeRules{rs},
		AdminPassword: adminPassword,
		Activity:      f.events,
		Metrics:       fakeMetrics{},
		Clients:       f.roster,
		Pinned:        f.pinned,
		Log:           slog.New(slog.DiscardHandler),
	})

	return f
}

// request sends method and path as a browser on the local network would, addressing the server by IP; cookie may be nil.
func (f *fixture) request(method, path, body string, cookie *http.Cookie) *http.Response {
	req := httptest.NewRequest(method, "http://192.168.1.2"+path, strings.NewReader(body))
	if cookie != nil {
		req.AddCookie(cookie)
	}

	w := httptest.NewRecorder()
	f.ServeHTTP(w, req)

	return w.Result()
}

// signIn returns the admin's session cookie.
func (f *fixture) signIn(t *testing.T) *http.Cookie {
	t.Helper()
	resp := f.request("POST", "/api/session", `{"password":"`+password+`"}`, nil)
	if resp.StatusCode != http.StatusNoContent || len(resp.Cookies()) != 1 {
		t.Fatalf("sign in = %d with %d cookies, want 204 and a session cookie", resp.StatusCode, len(resp.Cookies()))
	}

	return resp.Cookies()[0]
}

func decode[T any](t *testing.T, resp *http.Response) T {
	t.Helper()
	var v T
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}

	return v
}

func TestStatus(t *testing.T) {
	f := newFixture(t, password)
	type status struct {
		Version     string
		StartedAt   time.Time
		IP          string
		CheckHost   string
		Certificate struct{ SHA256 string }
		Admin       struct{ Configured, SignedIn bool }
	}

	got := decode[status](t, f.request("GET", "/api/status", "", nil))
	if got.Version != "1.2.3" || got.IP != "192.168.1.2" || got.CheckHost != "check.silencio.internal" || !got.Admin.Configured || got.Admin.SignedIn {
		t.Errorf("status = %+v, want the header fields and a configured admin who is not signed in", got)
	}

	if len(got.Certificate.SHA256) != 95 || strings.Count(got.Certificate.SHA256, ":") != 31 {
		t.Errorf("fingerprint = %q, want 32 colon-separated hex bytes", got.Certificate.SHA256)
	}

	if got := decode[status](t, f.request("GET", "/api/status", "", f.signIn(t))); !got.Admin.SignedIn {
		t.Error("status.admin.signedIn = false after signing in")
	}

	if got := decode[status](t, newFixture(t, "").request("GET", "/api/status", "", nil)); got.Admin.Configured {
		t.Error("status.admin.configured = true without a password")
	}
}

func TestAdminSignIn(t *testing.T) {
	f := newFixture(t, password)
	admin := []string{"/api/events", "/api/clients"}
	for _, path := range admin {
		if resp := f.request("GET", path, "", nil); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("GET %s without signing in = %d, want 401", path, resp.StatusCode)
		}
	}

	if resp := f.request("POST", "/api/session", `{"password":"wrong"}`, nil); resp.StatusCode != http.StatusUnauthorized || len(resp.Cookies()) != 0 {
		t.Errorf("wrong password = %d with %d cookies, want 401 and none", resp.StatusCode, len(resp.Cookies()))
	}

	cookie := f.signIn(t)
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("session cookie = %+v, want HttpOnly and SameSite=Strict", cookie)
	}

	if resp := f.request("GET", "/api/clients", "", cookie); resp.StatusCode != http.StatusOK {
		t.Errorf("GET /api/clients signed in = %d, want 200", resp.StatusCode)
	}

	f.request("DELETE", "/api/session", "", cookie)
	if resp := f.request("GET", "/api/clients", "", cookie); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /api/clients after signing out = %d, want 401", resp.StatusCode)
	}
}

func TestAdminIsOffWithoutAPassword(t *testing.T) {
	f := newFixture(t, "")
	for _, body := range []string{`{"password":""}`, `{"password":"anything"}`} {
		if resp := f.request("POST", "/api/session", body, nil); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("sign in %s with no password set = %d, want 401", body, resp.StatusCode)
		}
	}

	if resp := f.request("GET", "/api/events", "", &http.Cookie{Name: sessionCookie, Value: ""}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /api/events = %d, want 401 while no admin password is set", resp.StatusCode)
	}
}

func TestSignInIsRateLimited(t *testing.T) {
	f := newFixture(t, password)
	for range failureLimit {
		f.request("POST", "/api/session", `{"password":"wrong"}`, nil)
	}

	if resp := f.request("POST", "/api/session", `{"password":"`+password+`"}`, nil); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("sign in after %d wrong guesses = %d, want 429", failureLimit, resp.StatusCode)
	}
}

func TestMetricsHideTopsFromVisitors(t *testing.T) {
	f := newFixture(t, password)
	type response struct {
		Range   string
		Buckets []struct {
			Start   time.Time
			Blocked int64
		}
		Totals          struct{ Blocked, Removed int64 }
		Loaded          struct{ Rules, Hosts, Rulesets int }
		TopBlockedHosts []struct{ Host string }
		TopClients      []struct{ IP string }
	}

	visitor := decode[response](t, f.request("GET", "/api/metrics?range=24h", "", nil))
	if visitor.Range != "24h" || visitor.Totals.Blocked != 3 || len(visitor.Buckets) != 1 || visitor.Buckets[0].Blocked != 3 || visitor.Loaded.Rules != 1 || visitor.Loaded.Hosts != 2 || visitor.Loaded.Rulesets != 1 {
		t.Errorf("visitor metrics = %+v", visitor)
	}

	if len(visitor.TopBlockedHosts) != 0 || len(visitor.TopClients) != 0 {
		t.Errorf("visitor saw top hosts %v and clients %v, want neither", visitor.TopBlockedHosts, visitor.TopClients)
	}

	admin := decode[response](t, f.request("GET", "/api/metrics", "", f.signIn(t)))
	if admin.Range != "7d" || len(admin.TopBlockedHosts) != 1 || len(admin.TopClients) != 1 {
		t.Errorf("admin metrics = %+v, want the 7d default with tops", admin)
	}

	if empty := decode[map[string]any](t, newFixture(t, password).request("GET", "/api/metrics", "", nil)); empty["topBlockedHosts"] != nil {
		t.Error("visitor response has topBlockedHosts, want the key absent")
	}

	if resp := f.request("GET", "/api/metrics?range=1y", "", nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("GET /api/metrics?range=1y = %d, want 400", resp.StatusCode)
	}
}

func TestRulesets(t *testing.T) {
	f := newFixture(t, "")
	list := decode[[]struct {
		Name    string
		Rules   int
		Hosts   []string
		Skipped []struct {
			Line   int
			Reason string
		}
	}](t, f.request("GET", "/api/rulesets", "", nil))

	if len(list) != 1 || list[0].Name != "Example" || list[0].Rules != 1 || !slices.Equal(list[0].Hosts, []string{"example.com"}) || len(list[0].Skipped) != 1 || list[0].Skipped[0].Line != 2 {
		t.Errorf("rulesets = %+v, want Example with one rule on example.com and line 2 skipped", list)
	}
}

func TestClients(t *testing.T) {
	f := newFixture(t, password)
	cookie := f.signIn(t)
	list := decode[[]struct {
		IP, Name, NameSource string
		Today                struct{ Blocked, Rewritten int64 }
		Pinned               []string
	}](t, f.request("GET", "/api/clients", "", cookie))

	if len(list) != 1 || list[0].IP != "192.168.1.20" || list[0].NameSource != "reverse-dns" || list[0].Today.Blocked != 3 || !slices.Equal(list[0].Pinned, []string{"pinned.example.com"}) {
		t.Errorf("clients = %+v", list)
	}

	if resp := f.request("PUT", "/api/clients/192.168.1.20", `{"name":"Phone"}`, cookie); resp.StatusCode != http.StatusNoContent || !slices.Equal(f.roster.renamed, []string{"192.168.1.20 Phone"}) {
		t.Errorf("rename = %d, renamed %v, want 204 and Phone", resp.StatusCode, f.roster.renamed)
	}

	for _, bad := range []struct{ path, body string }{{"/api/clients/phone", `{"name":"x"}`}, {"/api/clients/192.168.1.20", `{"name":"` + strings.Repeat("x", 65) + `"}`}, {"/api/clients/192.168.1.20", `nope`}} {
		if resp := f.request("PUT", bad.path, bad.body, cookie); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("PUT %s %s = %d, want 400", bad.path, bad.body, resp.StatusCode)
		}
	}

	if resp := f.request("PUT", "/api/clients/192.168.1.20", `{"name":"Phone"}`, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("rename without signing in = %d, want 401", resp.StatusCode)
	}
}

func TestEventsStream(t *testing.T) {
	f := newFixture(t, password)
	for _, host := range []string{"one.example.com", "two.example.com"} {
		f.events.Record(activity.Event{Kind: activity.KindHTTP, Host: host, Action: activity.Blocked, Client: activity.Client{IP: phone}})
	}

	server := httptest.NewServer(f)
	t.Cleanup(server.Close)

	signIn, err := http.Post(server.URL+"/api/session", "application/json", strings.NewReader(`{"password":"`+password+`"}`))
	if err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequestWithContext(t.Context(), "GET", server.URL+"/api/events", nil)
	req.AddCookie(signIn.Cookies()[0])
	req.Header.Set("Last-Event-ID", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer resp.Body.Close()

	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("Content-Type = %q, want text/event-stream", resp.Header.Get("Content-Type"))
	}

	lines := bufio.NewScanner(resp.Body)
	var got []string
	for lines.Scan() && len(got) < 3 {
		got = append(got, lines.Text())
	}

	want := []string{"id: 2", "event: request"}
	if !slices.Equal(got[:2], want) || !strings.Contains(got[2], `"host":"two.example.com"`) {
		t.Errorf("stream began %q, want the event after id 1 only", got)
	}
}

func TestRootDownloadIsTheDERCertificate(t *testing.T) {
	f := newFixture(t, "")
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
	page := newFixture(t, "").request("GET", "/setup/", "", nil)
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
	f := newFixture(t, "")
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

func TestForgetPinned(t *testing.T) {
	f := newFixture(t, password)
	cookie := f.signIn(t)
	if resp := f.request("DELETE", "/api/pinned?client=192.168.1.20&host=pinned.example.com", "", cookie); resp.StatusCode != http.StatusNoContent {
		t.Errorf("DELETE /api/pinned = %d, want 204", resp.StatusCode)
	}

	if !slices.Equal(f.pinned.forgotten, []string{"192.168.1.20 pinned.example.com"}) {
		t.Errorf("forgotten = %v", f.pinned.forgotten)
	}

	if resp := f.request("DELETE", "/api/pinned?client=phone&host=pinned.example.com", "", cookie); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("DELETE with a bad client = %d, want 400", resp.StatusCode)
	}

	if resp := f.request("DELETE", "/api/pinned?client=192.168.1.20&host=other.example.com", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("DELETE without signing in = %d, want 401", resp.StatusCode)
	}

	if resp := f.request("GET", "/api/pinned", "", cookie); resp.StatusCode == http.StatusNoContent {
		t.Error("GET /api/pinned changed state, want DELETE only")
	}
}

func TestRejectsRequestsAddressedByName(t *testing.T) {
	f := newFixture(t, "")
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
	f := newFixture(t, "")
	named := New(Config{Root: f.root, Names: []string{"Silencio.Example.com"}, Log: slog.New(slog.DiscardHandler)})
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

func TestClientAddrTrustsForwardedForOnlyFromProxies(t *testing.T) {
	s := New(Config{Proxies: []netip.Prefix{netip.MustParsePrefix("172.20.20.0/24")}, Log: slog.New(slog.DiscardHandler)})
	for _, tc := range []struct{ name, remote, forwarded, want string }{
		{"no proxy", "203.0.113.9:1111", "", "203.0.113.9"},
		{"header from a stranger is ignored", "203.0.113.9:1111", "198.51.100.1", "203.0.113.9"},
		{"header from the proxy is believed", "172.20.20.100:1111", "198.51.100.1", "198.51.100.1"},
		{"spoofed first hop is skipped", "172.20.20.100:1111", "1.2.3.4, 198.51.100.1", "198.51.100.1"},
		{"chain of proxies", "172.20.20.100:1111", "198.51.100.1, 172.20.20.7", "198.51.100.1"},
		{"garbage falls back to the proxy", "172.20.20.100:1111", "not-an-ip", "172.20.20.100"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = tc.remote
			if tc.forwarded != "" {
				req.Header.Set("X-Forwarded-For", tc.forwarded)
			}

			if got := s.clientAddr(req); got.String() != tc.want {
				t.Errorf("clientAddr = %s, want %s", got, tc.want)
			}
		})
	}
}

// fakeRules serves one fixed ruleset.
type fakeRules struct{ *ruleset.Ruleset }

func (f fakeRules) Rulesets() []*ruleset.Ruleset { return []*ruleset.Ruleset{f.Ruleset} }

func (f fakeRules) Hosts() []string { return []string{"api.example.com", "example.com"} }
