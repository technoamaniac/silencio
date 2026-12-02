package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"sync"
	"testing"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/certauthority"
	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/engine"
	"github.com/technoamaniac/silencio/internal/rule"
)

type uppercase struct{}

func (uppercase) Apply(_ context.Context, _ *http.Request, body []byte) (rule.Result, error) {
	return rule.Result{Body: bytes.ToUpper(body), Removed: 1}, nil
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

// recordingPassthrough passes through the listed hosts and records handshake outcomes.
type recordingPassthrough struct {
	passHosts []string
	mu        sync.Mutex
	succeeded []string
	failed    []string
}

func (r *recordingPassthrough) ShouldPassThrough(_ netip.Addr, host string) bool {
	return slices.Contains(r.passHosts, host)
}

func (r *recordingPassthrough) HandshakeSucceeded(_ netip.Addr, host string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.succeeded = append(r.succeeded, host)
}

func (r *recordingPassthrough) HandshakeFailed(_ netip.Addr, host string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failed = append(r.failed, host)
}

type testSetup struct {
	proxyAddr   string
	roots       *x509.CertPool // Trusts silencio's root.
	upstream    *httptest.Server
	passthrough *recordingPassthrough
	upstreamGot chan *http.Request
	events      chan activity.Event
}

// Record keeps the proxy's events for tests to read.
func (s *testSetup) Record(event activity.Event) { s.events <- event }

// startProxy runs a proxy in front of an HTTPS upstream, with rules for example.com paths.
func startProxy(t *testing.T, passHosts ...string) *testSetup {
	t.Helper()

	return startCapturingProxy(t, nil, passHosts...)
}

// startCapturingProxy is startProxy with a Capturer, which may be nil.
func startCapturingProxy(t *testing.T, capturer Capturer, passHosts ...string) *testSetup {
	t.Helper()
	setup := &testSetup{passthrough: &recordingPassthrough{passHosts: passHosts}, upstreamGot: make(chan *http.Request, 10), events: make(chan activity.Event, 20)}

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

	ca, err := certauthority.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	setup.roots = x509.NewCertPool()
	setup.roots.AppendCertsFromPEM(ca.RootPEM())

	upstreamRoots := x509.NewCertPool()
	upstreamRoots.AddCert(setup.upstream.Certificate())
	dialer := &upstreamDialer{upstream: setup.upstream.Listener.Addr().String()}

	newRule := func(pattern string, action rule.Action, transform rule.Transform) rule.Rule {
		return rule.Rule{Text: pattern, Match: rule.Match{URL: regexp.MustCompile(pattern)}, Action: action, Transform: transform}
	}
	log := slog.New(slog.DiscardHandler)
	p := New(Config{
		CheckHost: "check.silencio.internal",
		Engine: engine.New([]rule.Rule{
			newRule(`/abort$`, rule.Abort, nil),
			newRule(`/empty$`, rule.Block, nil),
			newRule(`/rewrite$`, rule.Rewrite, uppercase{}),
		}, log),
		Certificates: ca,
		Domains:      domains.NewSet([]string{"example.com"}),
		Passthrough:  setup.passthrough,
		Recorder:     setup,
		Capturer:     capturer,
		Dialer:       dialer,
		Transport: &http.Transport{
			DialContext:        dialer.DialContext,
			TLSClientConfig:    &tls.Config{RootCAs: upstreamRoots},
			ForceAttemptHTTP2:  true,
			DisableCompression: true,
		},
		Log: log,
	})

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

			if issuer := resp.TLS.PeerCertificates[0].Issuer.CommonName; issuer != "silencio root" {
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

			if got := (<-s.upstreamGot).Header.Get("Accept-Encoding"); got != "gzip" {
				t.Errorf("upstream Accept-Encoding = %q, want gzip, the only encoding the engine decodes", got)
			}

			resp, _, err = get(t, client, "https://check.silencio.internal/", nil)
			if err != nil || resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != "*" {
				t.Errorf("trust check = (%v, %v), want 204 answered by silencio with CORS allowed", resp, err)
			}
		})
	}
}

func TestSplicedConnectionsReachTheRealServer(t *testing.T) {
	s := startProxy(t, "pinned.example.com")

	for _, host := range []string{"pinned.example.com", "www.example.com.other.test"} {
		t.Run(host, func(t *testing.T) {
			// The test upstream's certificate doesn't name these hosts, so the issuer is checked by hand below.
			client := s.client(nil, true)
			client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true

			resp, body, err := get(t, client, "https://"+host+"/hello", nil)
			if err != nil || body != "hello" {
				t.Fatalf("spliced GET = (%q, %v), want hello", body, err)
			}

			if issuer := resp.TLS.PeerCertificates[0].Issuer.CommonName; issuer == "silencio root" {
				t.Error("spliced connection was decrypted by silencio, want the real server's certificate")
			}
		})
	}
}

func TestHandshakeOutcomesAreReported(t *testing.T) {
	s := startProxy(t)
	if _, _, err := get(t, s.client(x509.NewCertPool(), true), "https://api.example.com/hello", nil); err == nil {
		t.Fatal("client without silencio's root connected, want a certificate error")
	}

	if _, _, err := get(t, s.client(s.roots, true), "https://api.example.com/hello", nil); err != nil {
		t.Fatal(err)
	}

	<-s.upstreamGot

	s.passthrough.mu.Lock()
	defer s.passthrough.mu.Unlock()

	if !slices.Equal(s.passthrough.failed, []string{"api.example.com"}) || !slices.Equal(s.passthrough.succeeded, []string{"api.example.com"}) {
		t.Errorf("reported failed %v and succeeded %v, want one of each for api.example.com", s.passthrough.failed, s.passthrough.succeeded)
	}
}

func TestConnectionWithoutServerNameIsClosed(t *testing.T) {
	s := startProxy(t)
	client := s.client(s.roots, true)
	if _, _, err := get(t, client, "https://127.0.0.1/hello", nil); err == nil {
		t.Error("request without a server name succeeded, want the connection closed")
	}
}

func TestRequestsAreRecorded(t *testing.T) {
	s := startProxy(t, "pinned.example.com")
	client := s.client(s.roots, false)
	// The query string must not reach the recorded path.
	for _, path := range []string{"hello?token=secret", "empty", "abort", "rewrite"} {
		_, _, _ = get(t, client, "https://api.example.com/"+path, nil)
	}

	want := []struct{ action, path, rule string }{
		{activity.Allowed, "/hello", ""},
		{activity.Blocked, "/empty", `/empty$`},
		{activity.Aborted, "/abort", `/abort$`},
		{activity.Rewritten, "/rewrite", `/rewrite$`},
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

	spliced := s.client(nil, false)
	spliced.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	if _, _, err := get(t, spliced, "https://pinned.example.com/hello", nil); err != nil {
		t.Fatal(err)
	}

	for event := <-s.events; ; event = <-s.events {
		if event.Action == activity.Passthrough {
			if event.Host != "pinned.example.com" {
				t.Errorf("passthrough event for %q, want pinned.example.com", event.Host)
			}

			break
		}
	}
}

// pathCapturer remembers the path of every response it is shown.
type pathCapturer chan string

func (c pathCapturer) Capture(resp *http.Response) { c <- resp.Request.URL.Path }

func TestCapturerSeesResponsesBeforeTheyAreRewritten(t *testing.T) {
	seen := make(pathCapturer, 4)
	s := startCapturingProxy(t, seen)
	client := s.client(s.roots, false)

	if _, body, err := get(t, client, "https://api.example.com/rewrite", http.Header{"Accept-Encoding": {"br"}}); err != nil || body != "HELLO" {
		t.Fatalf("rewritten GET = (%q, %v), want HELLO even while capturing", body, err)
	}

	if got := <-seen; got != "/rewrite" {
		t.Errorf("captured %q, want /rewrite", got)
	}

	if got := (<-s.upstreamGot).Header.Get("Accept-Encoding"); got != "gzip" {
		t.Errorf("upstream Accept-Encoding = %q, want gzip so captures can be decoded", got)
	}
}
