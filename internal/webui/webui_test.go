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
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/certauthority"
	"github.com/technoamaniac/silencio/internal/iprange"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/rulebook"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/services/metrics"
	"github.com/technoamaniac/silencio/internal/subscription"
)

const password = "correct horse"

var phone = netip.MustParseAddr("192.168.1.20")

type fakeMetrics struct{}

func (fakeMetrics) GetDeviceActivity(context.Context) ([]*metrics.DeviceActivity, error) {
	return []*metrics.DeviceActivity{{IP: phone, Blocked: 3}}, nil
}

func (fakeMetrics) Snapshot(_ context.Context, input *metrics.SnapshotInput) (*metrics.Snapshot, error) {
	if input.Range != metrics.Range24h && input.Range != metrics.Range7d && input.Range != metrics.Range30d {
		return nil, metrics.ErrRange
	}

	return &metrics.Snapshot{
		Range:      input.Range,
		Buckets:    []*metrics.Bucket{{Start: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), Counts: metrics.Counts{Blocked: 3, Removed: 7}}},
		Totals:     metrics.Counts{Blocked: 3, Removed: 7},
		TopHosts:   []*metrics.TopHost{{Host: "ads.example.com", Count: 3}},
		TopDevices: []*metrics.TopDevice{{IP: phone.String(), Name: "Phone", Blocked: 3}},
	}, nil
}

// fakeDevices holds two devices in memory and records the ones forgotten.
type fakeDevices struct{ forgotten []string }

func (*fakeDevices) GetDevices(context.Context) ([]*models.Device, error) {
	seen := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	earlier := seen.Add(-time.Hour)

	return []*models.Device{{IP: phone, LastSeen: &seen}, {IP: netip.MustParseAddr("192.168.1.21"), LastSeen: &earlier}}, nil
}

func (f *fakeDevices) Delete(_ context.Context, ip netip.Addr) error {
	f.forgotten = append(f.forgotten, ip.String())

	return nil
}

// fakeHostnames gives the phone a hostname and every other device none.
type fakeHostnames struct{}

func (fakeHostnames) Name(ip netip.Addr) string {
	if ip == phone {
		return "phone.lan"
	}

	return ""
}

// fakeSubscriptions reports one good and one failing URL and counts the checks asked for; busy makes Update find one already running.
type fakeSubscriptions struct {
	updates int
	busy    bool
}

func (*fakeSubscriptions) Status() []subscription.Status {
	checked := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)

	return []subscription.Status{
		{URL: "https://lists.example.com/ads.txt?token=secret", LastChecked: checked, LastChanged: checked.Add(-time.Hour), Bytes: 2048},
		{URL: "https://example.org/broken.txt", LastChecked: checked, Error: "server answered 404 Not Found"},
	}
}

func (f *fakeSubscriptions) Update(context.Context) bool {
	if f.busy {
		return false
	}

	f.updates++

	return true
}

type fixture struct {
	*Server
	devices       *fakeDevices
	subscriptions *fakeSubscriptions
	events        *activity.Log
	root          *x509.Certificate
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

	rs.Source = ruleset.SourceSubscription
	f := &fixture{devices: &fakeDevices{}, subscriptions: &fakeSubscriptions{}, events: activity.New(nil), root: ca.Root()}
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
		Devices:       f.devices,
		Hostnames:     fakeHostnames{},
		Subscriptions: f.subscriptions,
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
	admin := []string{"/api/events", "/api/devices", "/api/subscriptions"}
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

	if resp := f.request("GET", "/api/devices", "", cookie); resp.StatusCode != http.StatusOK {
		t.Errorf("GET /api/devices signed in = %d, want 200", resp.StatusCode)
	}

	f.request("DELETE", "/api/session", "", cookie)
	if resp := f.request("GET", "/api/devices", "", cookie); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /api/devices after signing out = %d, want 401", resp.StatusCode)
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
		TopDevices      []struct{ IP string }
	}

	visitor := decode[response](t, f.request("GET", "/api/metrics?range=24h", "", nil))
	if visitor.Range != "24h" || visitor.Totals.Blocked != 3 || len(visitor.Buckets) != 1 || visitor.Buckets[0].Blocked != 3 || visitor.Loaded.Rules != 1 || visitor.Loaded.Hosts != 2 || visitor.Loaded.Rulesets != 1 {
		t.Errorf("visitor metrics = %+v", visitor)
	}

	if len(visitor.TopBlockedHosts) != 0 || len(visitor.TopDevices) != 0 {
		t.Errorf("visitor saw top hosts %v and clients %v, want neither", visitor.TopBlockedHosts, visitor.TopDevices)
	}

	admin := decode[response](t, f.request("GET", "/api/metrics", "", f.signIn(t)))
	if admin.Range != "7d" || len(admin.TopBlockedHosts) != 1 || len(admin.TopDevices) != 1 {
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
		Source  string
		Rules   int
		Hosts   int
		Skipped []struct {
			Line   int
			Reason string
		}
	}](t, f.request("GET", "/api/rulesets", "", nil))

	if len(list) != 1 || list[0].Name != "Example" || list[0].Source != "subscription" || list[0].Rules != 1 || list[0].Hosts != 1 || len(list[0].Skipped) != 1 || list[0].Skipped[0].Line != 2 {
		t.Errorf("rulesets = %+v, want Example from a subscription with one rule on example.com and line 2 skipped", list)
	}
}

func TestSubscriptionsAreAdminOnly(t *testing.T) {
	f := newFixture(t, password)
	for _, path := range []string{"/api/rulesets", "/api/metrics", "/api/status"} {
		body, _ := io.ReadAll(f.request("GET", path, "", nil).Body)
		if strings.Contains(string(body), "example.org") || strings.Contains(string(body), "token") {
			t.Errorf("GET %s for a visitor = %s, want no subscription URL", path, body)
		}
	}

	if resp := f.request("POST", "/api/subscriptions/update", "", nil); resp.StatusCode != http.StatusUnauthorized || f.subscriptions.updates != 0 {
		t.Errorf("POST /api/subscriptions/update without signing in = %d after %d checks, want 401 and none", resp.StatusCode, f.subscriptions.updates)
	}

	cookie := f.signIn(t)
	list := decode[[]struct {
		URL         string
		LastChecked *time.Time
		LastChanged *time.Time
		Bytes       int64
		Error       string
	}](t, f.request("GET", "/api/subscriptions", "", cookie))

	if len(list) != 2 || list[0].Bytes != 2048 || list[0].LastChanged == nil || list[0].Error != "" || list[1].Error == "" || list[1].LastChanged != nil {
		t.Errorf("subscriptions = %+v, want a good one with its size and a failing one with its error and no copy", list)
	}

	if resp := f.request("POST", "/api/subscriptions/update", "", cookie); resp.StatusCode != http.StatusNoContent || f.subscriptions.updates != 1 {
		t.Errorf("POST /api/subscriptions/update = %d after %d checks, want 204 and one check", resp.StatusCode, f.subscriptions.updates)
	}

	f.subscriptions.busy = true
	if resp := f.request("POST", "/api/subscriptions/update", "", cookie); resp.StatusCode != http.StatusAccepted {
		t.Errorf("POST /api/subscriptions/update while a check runs = %d, want 202", resp.StatusCode)
	}
}

func TestDevices(t *testing.T) {
	f := newFixture(t, password)
	cookie := f.signIn(t)
	list := decode[[]struct {
		IP, Hostname string
		Today        struct{ Blocked, Rewritten int64 }
	}](t, f.request("GET", "/api/devices", "", cookie))

	if len(list) != 2 || list[0].IP != "192.168.1.20" || list[0].Hostname != "phone.lan" || list[0].Today.Blocked != 3 {
		t.Errorf("devices = %+v, want them in the order the service gave, the phone with its hostname", list)
	}

	if list[1].IP != "192.168.1.21" || list[1].Hostname != "" {
		t.Errorf("devices[1] = %+v, want a device with no hostname listed too", list[1])
	}

	if resp := f.request("DELETE", "/api/devices/192.168.1.20", "", cookie); resp.StatusCode != http.StatusNoContent || !slices.Equal(f.devices.forgotten, []string{"192.168.1.20"}) {
		t.Errorf("DELETE /api/devices/192.168.1.20 = %d, forgotten %v, want 204 and the phone forgotten", resp.StatusCode, f.devices.forgotten)
	}

	if resp := f.request("DELETE", "/api/devices/phone", "", cookie); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("DELETE /api/devices/phone = %d, want 400", resp.StatusCode)
	}

	if resp := f.request("DELETE", "/api/devices/192.168.1.20", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("DELETE /api/devices/192.168.1.20 without signing in = %d, want 401", resp.StatusCode)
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

func (f fakeRules) HostCount() int { return 2 }

func (f fakeRules) Lookup(host string) []rulebook.Match {
	if host == "example.com" || strings.HasSuffix(host, ".example.com") {
		return []rulebook.Match{{List: "Example", Entry: "example.com"}}
	}

	return nil
}

func TestCheckSaysWhichListInterceptsAHost(t *testing.T) {
	f := newFixture(t, "")
	type result struct {
		Host        string
		Intercepted bool
		Matches     []struct{ List, Entry string }
	}

	for _, tt := range []struct {
		query     string
		host      string
		listed    bool
		wantEntry string
	}{
		{"api.example.com", "api.example.com", true, "example.com"},
		{"https://Sub.Example.com/path?q=1", "sub.example.com", true, "example.com"},
		{"example.com.", "example.com", true, "example.com"},
		{"example.net", "example.net", false, ""},
	} {
		t.Run(tt.query, func(t *testing.T) {
			got := decode[result](t, f.request("GET", "/api/check?host="+url.QueryEscape(tt.query), "", nil))
			if got.Host != tt.host || got.Intercepted != tt.listed || got.Matches == nil && tt.listed || tt.listed && (got.Matches[0].List != "Example" || got.Matches[0].Entry != tt.wantEntry) {
				t.Errorf("GET /api/check?host=%s = %+v, want host %s intercepted %v via %q", tt.query, got, tt.host, tt.listed, tt.wantEntry)
			}
		})
	}

	for _, bad := range []string{"", "localhost", "example", ".com", "a..com", "exa mple.com", "10.0.0.1", "https://example"} {
		if resp := f.request("GET", "/api/check?host="+url.QueryEscape(bad), "", nil); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("GET /api/check?host=%q = %d, want 400, since it isn't a domain like example.com", bad, resp.StatusCode)
		}
	}
}

func TestConcurrentGuessesShareTheLimit(t *testing.T) {
	f := newFixture(t, password)
	var wg sync.WaitGroup
	var unlimited atomic.Int32
	for range 5 * failureLimit {
		wg.Go(func() {
			if f.request("POST", "/api/session", `{"password":"wrong"}`, nil).StatusCode != http.StatusTooManyRequests {
				unlimited.Add(1)
			}
		})
	}

	wg.Wait()
	if got := unlimited.Load(); got != failureLimit {
		t.Errorf("concurrent wrong guesses checked = %d, want %d", got, failureLimit)
	}
}

func TestClientsOutsideTheAllowedRangesAreForbidden(t *testing.T) {
	f := newFixture(t, password)
	f.cfg.AllowedClients = iprange.Set{netip.MustParsePrefix("10.0.0.0/8")}
	if resp := f.request("GET", "/api/status", "", nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("GET /api/status from 192.0.2.1 with only 10.0.0.0/8 allowed = %d, want 403", resp.StatusCode)
	}
}

func TestAllowedClientsAreCheckedThroughTrustedProxies(t *testing.T) {
	f := newFixture(t, password)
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
