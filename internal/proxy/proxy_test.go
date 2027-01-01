package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/certauthority"
	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/engine"
	"github.com/technoamaniac/silencio/internal/iprange"
	"github.com/technoamaniac/silencio/internal/limiter"
	"github.com/technoamaniac/silencio/internal/rule"
)

type uppercase struct{}

func (uppercase) Apply(_ context.Context, _ *http.Request, body []byte) (rule.Result, error) {
	return rule.Result{Body: bytes.ToUpper(body), Removed: 1}, nil
}

// unchanged is a transform that never finds anything to remove.
type unchanged struct{}

func (unchanged) Apply(context.Context, *http.Request, []byte) (rule.Result, error) {
	return rule.Result{}, nil
}

// upstreamDialer sends every connection to the test upstream and records the addresses asked for.
type upstreamDialer struct {
	upstream string
	mu       sync.Mutex
	dialed   []string
}

func (d *upstreamDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, address)
	d.mu.Unlock()

	return (&net.Dialer{}).DialContext(ctx, network, d.upstream)
}

type testSetup struct {
	proxyAddr   string
	roots       *x509.CertPool // Trusts silencio's root.
	upstream    *httptest.Server
	upstreamGot chan *http.Request
	events      chan activity.Event
}

// Record keeps the proxy's events for tests to read.
func (s *testSetup) Record(event activity.Event) { s.events <- event }

// startProxy runs a proxy in front of an HTTPS upstream, with rules for example.com paths.
func startProxy(t *testing.T) *testSetup {
	t.Helper()

	return startProxyWith(t, func(*Config) {})
}

// startProxyWith is startProxy with its Config changed by configure first.
func startProxyWith(t testing.TB, configure func(*Config)) *testSetup {
	t.Helper()
	setup := &testSetup{upstreamGot: make(chan *http.Request, 10), events: make(chan activity.Event, 20)}

	setup.upstream = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		setup.upstreamGot <- req
		if req.Header.Get("Accept-Encoding") == "gzip" {
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			_, _ = zw.Write([]byte("hello"))
			_ = zw.Close()

			return
		}

		_, _ = w.Write([]byte("hello"))
	}))
	setup.upstream.EnableHTTP2 = true
	setup.upstream.StartTLS()
	t.Cleanup(setup.upstream.Close)

	ca, err := certauthority.LoadOrCreate(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}

	setup.roots = x509.NewCertPool()
	setup.roots.AddCert(ca.Root())

	upstreamRoots := x509.NewCertPool()
	upstreamRoots.AddCert(setup.upstream.Certificate())
	dialer := &upstreamDialer{upstream: setup.upstream.Listener.Addr().String()}

	newRule := func(pattern string, action rule.Action, transform rule.Transform) rule.Rule {
		return rule.Rule{Text: pattern, Match: rule.Match{URL: regexp.MustCompile(pattern)}, Action: action, Transform: transform}
	}
	log := slog.New(slog.DiscardHandler)
	cfg := &Config{
		CheckHost:   "check.silencio.internal",
		CheckAnswer: "this-silencio",
		IsCheckOrigin: func(origin string) bool {
			return origin == "https://192.0.2.10:8443"
		},
		Engine: engine.New([]rule.Rule{
			newRule(`/abort$`, rule.Abort, nil),
			newRule(`/empty$`, rule.Block, nil),
			newRule(`/rewrite$`, rule.Rewrite, uppercase{}),
			newRule(`/unchanged$`, rule.Rewrite, unchanged{}),
		}, nil, nil, log),
		Certificates: ca,
		Domains:      testDomains{intercepted: domains.NewSet([]string{"example.com"}), retired: domains.NewSet([]string{"other.test"})},
		Recorder:     setup,
		Dialer:       dialer,
		Transport: &http.Transport{
			DialContext:        dialer.DialContext,
			TLSClientConfig:    &tls.Config{RootCAs: upstreamRoots},
			ForceAttemptHTTP2:  true,
			DisableCompression: true,
		},
		Log: log,
	}
	configure(cfg)
	p := New(cfg)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	setup.proxyAddr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error)
	go func() { served <- p.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("Serve returned %v after cancel, want nil", err)
		}
	})

	return setup
}

// client returns an HTTP client that connects every request to the proxy and trusts roots.
func (s *testSetup) client(roots *x509.CertPool, http2 bool) *http.Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, s.proxyAddr)
		},
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2: http2,
	}
	if !http2 {
		transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}

	return &http.Client{Transport: transport}
}

// proxiedClient is an HTTP/1.1 client whose connections start with a PROXY header naming from as the client, as a trusted proxy's do.
func (s *testSetup) proxiedClient(from string) *http.Client {
	client := s.client(s.roots, false)
	client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, s.proxyAddr)
		if err != nil {
			return nil, err
		}

		_, err = fmt.Fprintf(conn, "PROXY TCP4 %s 192.0.2.10 5555 443\r\n", from)

		return conn, err
	}

	return client
}

func get(t *testing.T, client *http.Client, url string, header http.Header) (*http.Response, string, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), "GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}

	req.Header = header
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}

	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)

	return resp, string(body), err
}

func TestInterceptedRequests(t *testing.T) {
	s := startProxy(t)
	for _, http2 := range []bool{true, false} {
		client := s.client(s.roots, http2)
		t.Run(map[bool]string{true: "HTTP/2", false: "HTTP/1.1"}[http2], func(t *testing.T) {
			resp, body, err := get(t, client, "https://api.example.com/hello", nil)
			if err != nil || resp.StatusCode != http.StatusOK || body != "hello" {
				t.Fatalf("forwarded GET = (%v, %q, %v), want 200 hello", resp, body, err)
			}

			if resp.ProtoMajor != map[bool]int{true: 2, false: 1}[http2] {
				t.Errorf("protocol = %s, want HTTP/%d", resp.Proto, map[bool]int{true: 2, false: 1}[http2])
			}

			if issuer := resp.TLS.PeerCertificates[0].Issuer.CommonName; issuer != "Silencio" {
				t.Errorf("certificate issuer = %q, want silencio's root", issuer)
			}

			if got := <-s.upstreamGot; got.Host != "api.example.com" {
				t.Errorf("upstream Host = %q, want api.example.com", got.Host)
			}

			resp, _, err = get(t, client, "https://api.example.com/empty", nil)
			if err != nil || resp.StatusCode != http.StatusNoContent {
				t.Errorf("blocked GET = (%v, %v), want 204", resp, err)
			}

			if _, _, err := get(t, client, "https://api.example.com/abort", nil); err == nil {
				t.Error("aborted GET succeeded, want a network error")
			}

			resp, body, err = get(t, client, "https://api.example.com/rewrite", http.Header{"Accept-Encoding": {"br"}})
			if err != nil || body != "HELLO" || resp.Header.Get("Content-Encoding") != "" {
				t.Errorf("rewritten GET = (%q, encoding %q, %v), want HELLO uncompressed", body, resp.Header.Get("Content-Encoding"), err)
			}

			if got := (<-s.upstreamGot).Header.Get("Accept-Encoding"); got != "" {
				t.Errorf("upstream Accept-Encoding for a client without gzip = %q, want none, so the body comes unencoded", got)
			}

			resp, body, err = get(t, client, "https://api.example.com/rewrite", http.Header{"Accept-Encoding": {"gzip, br"}})
			if err != nil || body != "HELLO" || resp.Header.Get("Content-Encoding") != "" {
				t.Errorf("rewritten GET accepting gzip = (%q, encoding %q, %v), want HELLO uncompressed", body, resp.Header.Get("Content-Encoding"), err)
			}

			if got := (<-s.upstreamGot).Header.Get("Accept-Encoding"); got != "gzip" {
				t.Errorf("upstream Accept-Encoding for a client with gzip = %q, want gzip alone, the only encoding the engine decodes", got)
			}

			for origin, wantAllowed := range map[string]string{"https://192.0.2.10:8443": "https://192.0.2.10:8443", "https://evil.example": "", "": ""} {
				header := http.Header{}
				if origin != "" {
					header.Set("Origin", origin)
				}

				resp, body, err = get(t, client, "https://check.silencio.internal/", header)
				if err != nil || resp.StatusCode != http.StatusOK || body != "this-silencio" || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Vary") != "Origin" {
					t.Errorf("trust check from %q = (%v, %q, %v), want 200 with CheckAnswer, varying by Origin and not stored", origin, resp, body, err)

					continue
				}

				if got := resp.Header.Get("Access-Control-Allow-Origin"); got != wantAllowed {
					t.Errorf("trust check from %q: Access-Control-Allow-Origin = %q, want %q, so only silencio's own pages read it", origin, got, wantAllowed)
				}
			}
		})
	}
}

func TestHostsNotInterceptedAreSplicedOnlyIfRecentlyIntercepted(t *testing.T) {
	s := startProxy(t)
	// The test upstream's certificate doesn't name these hosts, so the issuer is checked by hand below.
	client := s.client(nil, true)
	client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true

	resp, body, err := get(t, client, "https://www.example.com.other.test/hello", nil)
	if err != nil || body != "hello" {
		t.Fatalf("GET to a host intercepted until a reload = (%q, %v), want hello from the real server", body, err)
	}

	if issuer := resp.TLS.PeerCertificates[0].Issuer.CommonName; issuer == "Silencio" {
		t.Error("spliced connection was decrypted by silencio, want the real server's certificate")
	}

	if _, _, err := get(t, client, "https://never.example.net/hello", nil); err == nil {
		t.Error("GET to a host silencio never intercepted succeeded, want the connection closed so silencio is no open relay")
	}
}

// testDomains intercepts the hosts in intercepted and reports those in retired as intercepted until a reload.
type testDomains struct {
	intercepted, retired *domains.Set
}

func (d testDomains) IsIntercepted(host string) bool  { return d.intercepted.IsIntercepted(host) }
func (d testDomains) WasIntercepted(host string) bool { return d.retired.IsIntercepted(host) }

func TestConnectionWithoutServerNameIsClosed(t *testing.T) {
	s := startProxy(t)
	client := s.client(s.roots, true)
	if _, _, err := get(t, client, "https://127.0.0.1/hello", nil); err == nil {
		t.Error("request without a server name succeeded, want the connection closed")
	}
}

func TestRequestsAreRecorded(t *testing.T) {
	s := startProxy(t)
	client := s.client(s.roots, false)
	// The query string must not reach the recorded path.
	for _, path := range []string{"hello?token=secret", "empty", "abort", "rewrite", "unchanged"} {
		_, _, _ = get(t, client, "https://api.example.com/"+path, nil)
	}

	want := []struct {
		action     activity.Action
		path, rule string
	}{
		{activity.HTTPAllowed, "/hello", ""},
		{activity.HTTPBlocked, "/empty", `/empty$`},
		{activity.HTTPAborted, "/abort", `/abort$`},
		{activity.HTTPRewritten, "/rewrite", ""},
		{activity.HTTPAllowed, "/unchanged", ""},
	}
	// Requests are recorded as they finish, so they are matched by path; the client retries an aborted GET, which records it twice.
	got := map[string]activity.Event{}
	for len(got) < len(want) {
		event := <-s.events
		got[event.Path] = event
	}

	for _, w := range want {
		event := got[w.path]
		if event.Action != w.action || event.Rule != w.rule || event.Host != "api.example.com" || event.Kind != activity.KindHTTP || !event.Client.IP.IsLoopback() || event.Method != "GET" {
			t.Errorf("event for %s = %+v, want %s by rule %q on api.example.com from loopback", w.path, event, w.action, w.rule)
		}
	}

	if got["/rewrite"].Removed != 1 {
		t.Errorf("rewritten event removed %d items, want 1", got["/rewrite"].Removed)
	}

	rewritten := got["/rewrite"]
	if len(rewritten.RewriteRules) != 1 || rewritten.RewriteRules[0].Removed != 1 || rewritten.RewriteRules[0].Rule != `/rewrite$` || rewritten.SizeBefore == 0 || rewritten.SizeAfter == 0 || rewritten.Status != http.StatusOK || rewritten.Proto == "" {
		t.Errorf("rewritten event = %+v, want the rewrite rule with 1 removed, both body sizes, the upstream's status and the client's protocol", rewritten)
	}

	if unchanged := got["/unchanged"]; len(unchanged.RewriteRules) != 1 || unchanged.RewriteRules[0].Rule != `/unchanged$` || unchanged.RewriteRules[0].Removed != 0 || unchanged.Removed != 0 || unchanged.SizeBefore != 0 {
		t.Errorf("event for a rewrite rule that removed nothing = %+v, want the rule listed with nothing removed and no body sizes", unchanged)
	}

	if blocked := got["/empty"]; blocked.Status != http.StatusNoContent {
		t.Errorf("blocked event status = %d, want 204, silencio's own answer", blocked.Status)
	}

	if allowed := got["/hello"]; allowed.Status != http.StatusOK || allowed.UserAgent == "" {
		t.Errorf("allowed event = %+v, want the upstream's 200 and the client's user agent", allowed)
	}
}

// pathCapturer remembers the path of every response it is shown.
type pathCapturer chan string

func (c pathCapturer) Capture(resp *http.Response) { c <- resp.Request.URL.Path }

func TestCapturerSeesResponsesBeforeTheyAreRewritten(t *testing.T) {
	seen := make(pathCapturer, 4)
	s := startProxyWith(t, func(cfg *Config) { cfg.Capturer = seen })
	client := s.client(s.roots, false)

	if _, body, err := get(t, client, "https://api.example.com/rewrite", http.Header{"Accept-Encoding": {"br"}}); err != nil || body != "HELLO" {
		t.Fatalf("rewritten GET = (%q, %v), want HELLO even while capturing", body, err)
	}

	if got := <-seen; got != "/rewrite" {
		t.Errorf("captured %q, want /rewrite", got)
	}

	if got := (<-s.upstreamGot).Header.Get("Accept-Encoding"); got != "" {
		t.Errorf("upstream Accept-Encoding = %q, want none for a client that can't read gzip, even while capturing", got)
	}
}

func TestRequestsForHostsNotInterceptedAreMisdirected(t *testing.T) {
	s := startProxy(t)
	for _, http2 := range []bool{true, false} {
		t.Run(map[bool]string{true: "HTTP/2", false: "HTTP/1.1"}[http2], func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), "GET", "https://api.example.com/hello", nil)
			if err != nil {
				t.Fatal(err)
			}

			req.Host = "internal.example.net"
			resp, err := s.client(s.roots, http2).Do(req)
			if err != nil {
				t.Fatal(err)
			}

			resp.Body.Close()
			if resp.StatusCode != http.StatusMisdirectedRequest {
				t.Errorf("GET with Host %s = %d, want 421", req.Host, resp.StatusCode)
			}
		})
	}
}

func TestClientsOutsideTheAllowedRangesAreHungUpOn(t *testing.T) {
	s := startProxyWith(t, func(cfg *Config) { cfg.AllowedClients = iprange.Set{netip.MustParsePrefix("10.0.0.0/8")} })
	if _, _, err := get(t, s.client(s.roots, false), "https://api.example.com/hello", nil); err == nil {
		t.Error("GET from 127.0.0.1 with only 10.0.0.0/8 allowed succeeded, want the connection closed")
	}
}

func TestTrustedProxiesNameTheClient(t *testing.T) {
	s := startProxyWith(t, func(cfg *Config) {
		cfg.Proxies = iprange.Set{netip.MustParsePrefix("127.0.0.0/8")}
		cfg.AllowedClients = iprange.Set{netip.MustParsePrefix("10.0.0.0/8")}
	})
	if resp, body, err := get(t, s.proxiedClient("10.1.2.3"), "https://api.example.com/hello", nil); err != nil || body != "hello" {
		t.Fatalf("GET through a trusted proxy = (%v, %q, %v), want 200 hello", resp, body, err)
	}

	if event := <-s.events; event.Client.IP != netip.MustParseAddr("10.1.2.3") {
		t.Errorf("recorded client = %s, want 10.1.2.3 from the PROXY header", event.Client.IP)
	}

	if _, _, err := get(t, s.client(s.roots, false), "https://api.example.com/hello", nil); err == nil {
		t.Error("GET from a trusted proxy without a PROXY header succeeded, want the connection closed")
	}
}

// sinkholes is a Resolver whose upstream blocks the hosts it holds.
type sinkholes map[string]bool

func (s sinkholes) LookupSinkhole(_ context.Context, host string) ([]netip.Addr, bool) {
	return nil, s[host]
}

func TestHostsTheUpstreamBlocksAreHungUpOn(t *testing.T) {
	s := startProxyWith(t, func(cfg *Config) { cfg.Resolver = sinkholes{"ads.example.com": true} })
	if _, _, err := get(t, s.client(s.roots, false), "https://ads.example.com/hello", nil); err == nil {
		t.Error("GET for a host the upstream blocks succeeded, want the connection closed")
	}

	if _, body, err := get(t, s.client(s.roots, false), "https://api.example.com/hello", nil); err != nil || body != "hello" {
		t.Errorf("GET for a host the upstream answers = (%q, %v), want hello", body, err)
	}
}

// bypassSwitch is a Bypasser that is bypassed for everyone while it is on.
type bypassSwitch struct{ atomic.Bool }

func (s *bypassSwitch) IsBypassed(netip.Addr) bool { return s.Load() }

func TestBypassedClientsArePassedThrough(t *testing.T) {
	bypassed := &bypassSwitch{}
	s := startProxyWith(t, func(cfg *Config) { cfg.Bypasser = bypassed })

	// A connection decrypted before the bypass carries its next requests out untouched.
	client := s.client(s.roots, true)
	if resp, _, err := get(t, client, "https://api.example.com/empty", nil); err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("blocked GET before the bypass = (%v, %v), want 204", resp, err)
	}

	bypassed.Store(true)
	for _, path := range []string{"/empty", "/rewrite"} {
		resp, body, err := get(t, client, "https://api.example.com"+path, nil)
		if err != nil || resp.StatusCode != http.StatusOK || body != "hello" || resp.TLS.PeerCertificates[0].Issuer.CommonName != "Silencio" {
			t.Errorf("GET %s on a connection decrypted before the bypass = (%v, %q, %v), want 200 hello on the same connection", path, resp, body, err)
		}
	}

	// A new connection goes to the real server, whose certificate the test upstream's doesn't name, so its issuer is checked by hand.
	fresh := s.client(nil, true)
	fresh.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	resp, body, err := get(t, fresh, "https://api.example.com/empty", nil)
	if err != nil || body != "hello" || resp.TLS.PeerCertificates[0].Issuer.CommonName == "Silencio" {
		t.Errorf("GET on a new connection while bypassed = (%v, %q, %v), want hello from the real server, not decrypted", resp, body, err)
	}

	// The check host is still answered, so the setup page can test the device.
	if _, body, err := get(t, s.client(s.roots, true), "https://check.silencio.internal/", nil); err != nil || body != "this-silencio" {
		t.Errorf("trust check while bypassed = (%q, %v), want this-silencio", body, err)
	}
}

// roundTripFunc is an http.RoundTripper made from a function.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// lockedBuffer is a bytes.Buffer that a logger and a test may use at once.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

func TestRequestsTheClientCancelsAreNotLogged(t *testing.T) {
	var logged lockedBuffer
	s := startProxyWith(t, func(cfg *Config) {
		cfg.Log = slog.New(slog.NewTextHandler(&logged, nil))
		cfg.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			<-req.Context().Done()

			return nil, req.Context().Err()
		})
	})

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, "GET", "https://api.example.com/slow", nil)
	if resp, err := s.client(s.roots, false).Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("GET with a cancelled context succeeded, want it cancelled")
	}

	<-s.events // Recorded once the proxy has finished with the request.
	if strings.Contains(logged.String(), "upstream request failed") {
		t.Errorf("proxy logged %q for a request the client cancelled, want nothing", logged.String())
	}
}

func TestClientsOverTheirLimitAreHungUpOn(t *testing.T) {
	s := startProxyWith(t, func(cfg *Config) { cfg.Limiter = limiter.New(&limiter.Config{Rate: 0.001, Burst: 2}) }) // Two connections in a burst.
	for i := range 2 {
		client := s.client(s.roots, false)
		client.Transport.(*http.Transport).DisableKeepAlives = true

		if _, body, err := get(t, client, "https://api.example.com/hello", nil); err != nil || body != "hello" {
			t.Fatalf("GET %d within the limit = (%q, %v), want hello", i+1, body, err)
		}
	}

	client := s.client(s.roots, false)
	client.Transport.(*http.Transport).DisableKeepAlives = true

	if _, _, err := get(t, client, "https://api.example.com/hello", nil); err == nil {
		t.Error("third connection within a moment succeeded, want it closed")
	}
}

func TestConnectionsPastTheMostHeldAreClosed(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*Config)
		from      string // Who connects while 10.0.0.1 holds a connection.
		wantOK    bool
	}{
		{name: "past the proxy's most", configure: func(cfg *Config) { cfg.maxConns = 1 }, from: "10.0.0.2"},
		{name: "past a client's most", configure: func(cfg *Config) { cfg.maxClientConns = 1 }, from: "10.0.0.1"},
		{name: "another client within its most", configure: func(cfg *Config) { cfg.maxClientConns = 1 }, from: "10.0.0.2", wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := startProxyWith(t, func(cfg *Config) {
				cfg.Proxies = iprange.Set{netip.MustParsePrefix("127.0.0.0/8")}
				tt.configure(cfg)
			})
			holder := s.proxiedClient("10.0.0.1")
			if _, body, err := get(t, holder, "https://api.example.com/hello", nil); err != nil || body != "hello" {
				t.Fatalf("GET from 10.0.0.1 = (%q, %v), want hello", body, err)
			}

			other := s.proxiedClient(tt.from)
			_, body, err := get(t, other, "https://api.example.com/hello", nil)
			if got := err == nil && body == "hello"; got != tt.wantOK {
				t.Fatalf("GET from %s while 10.0.0.1 holds a connection = (%q, %v), want it through %v", tt.from, body, err, tt.wantOK)
			}

			// The proxy closes a connection a client hung up on only after a grace period, so its place is freed a little later.
			holder.CloseIdleConnections()
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				if _, body, err := get(t, other, "https://api.example.com/hello", nil); err == nil && body == "hello" {
					break
				}

				if time.Now().After(deadline) {
					t.Fatalf("GET from %s after 10.0.0.1 hung up kept failing, want its place freed", tt.from)
				}
			}
		})
	}
}

func TestRewritesPastTheBudgetPassUntouched(t *testing.T) {
	budgets := map[string]func(*Config){
		"the proxy's": func(cfg *Config) { cfg.rewriteBuffers = 5 },
		"a client's":  func(cfg *Config) { cfg.clientRewriteBuffers = 5 },
	}
	for name, configure := range budgets {
		t.Run(name, func(t *testing.T) {
			s := startProxyWith(t, configure) // Room for one hello, not the longer gzip of it.
			client := s.client(s.roots, false)
			requests := []struct {
				acceptEncoding string
				wantBody       string
				wantEncoding   string
			}{
				{acceptEncoding: "br", wantBody: "HELLO"},
				{acceptEncoding: "br", wantBody: "HELLO"}, // The first gave its room back once sent.
				{acceptEncoding: "gzip", wantEncoding: "gzip"},
				{acceptEncoding: "br", wantBody: "HELLO"},
			}
			for i, r := range requests {
				resp, body, err := get(t, client, "https://api.example.com/rewrite", http.Header{"Accept-Encoding": {r.acceptEncoding}})
				if err != nil {
					t.Fatalf("GET %d accepting %s: %v", i+1, r.acceptEncoding, err)
				}

				if got := resp.Header.Get("Content-Encoding"); got != r.wantEncoding || (r.wantBody != "" && body != r.wantBody) {
					t.Errorf("GET %d accepting %s = (%q, encoding %q), want (%q, encoding %q)", i+1, r.acceptEncoding, body, got, r.wantBody, r.wantEncoding)
				}
			}
		})
	}
}
