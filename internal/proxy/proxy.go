// Package proxy terminates TLS for intercepted hosts, applies the engine to each request, and forwards to the real server.
package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/engine"
	"github.com/technoamaniac/silencio/internal/iprange"
	"github.com/technoamaniac/silencio/internal/rule"
)

const (
	handshakeTimeout = 10 * time.Second
	dialTimeout      = 10 * time.Second
)

// Engine decides what happens to each request and rewrites responses.
type Engine interface {
	ActionFor(ctx context.Context, req *http.Request) (rule.Action, *rule.Rule)
	WillRewrite(req *http.Request) bool
	RewriteResponse(ctx context.Context, req *http.Request, resp *http.Response) engine.Rewrite
}

// Recorder is told what the proxy did for each request; it must not block.
type Recorder interface {
	Record(activity.Event)
}

// CertificateAuthority issues the certificate silencio presents for a client's server name.
type CertificateAuthority interface {
	GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
}

// Domains reports whether silencio intercepts a host.
type Domains interface {
	Contains(host string) bool
}

// Dialer connects to a host's real address, which must not come from the resolver that forwards to silencio.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Capturer saves responses for debugging rulesets, and must leave resp readable.
type Capturer interface {
	Capture(resp *http.Response)
}

// Config holds what a Proxy needs; Recorder, Capturer, CheckHost, AllowedClients and Proxies may be empty, and Transport defaults to HTTPS through Dialer.
type Config struct {
	CheckHost      string // A host the proxy always intercepts and answers itself with 204, so the setup page can test whether a device trusts the root.
	Engine         Engine
	Certificates   CertificateAuthority
	Domains        Domains
	Recorder       Recorder
	Capturer       Capturer
	Dialer         Dialer
	Transport      http.RoundTripper
	AllowedClients iprange.Set // The only source addresses served; empty serves everyone.
	Proxies        iprange.Set // Proxies whose connections must start with a PROXY protocol header naming the real client.
	Log            *slog.Logger
}

// Proxy accepts TLS connections meant for real servers and either intercepts or splices them.
type Proxy struct {
	cfg       Config
	tlsConfig *tls.Config
	upstream  *httputil.ReverseProxy
}

// New returns a Proxy for cfg.
func New(cfg Config) *Proxy {
	if cfg.Transport == nil {
		cfg.Transport = &http.Transport{
			DialContext:           cfg.Dialer.DialContext,
			ForceAttemptHTTP2:     true,
			DisableCompression:    true,
			TLSHandshakeTimeout:   handshakeTimeout,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConnsPerHost:   16,
		}
	}

	upstream := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			// Real servers are always reached on 443, whatever port the client used to reach silencio.
			host := hostWithoutPort(pr.In.Host)
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = host
			pr.Out.Host = host
			// The engine and the capturer decode only gzip, so they ask for gzip if the client accepts it and for an unencoded body otherwise, since an untouched body is forwarded as received.
			if cfg.Capturer != nil || cfg.Engine.WillRewrite(pr.In) {
				if strings.Contains(strings.ToLower(pr.In.Header.Get("Accept-Encoding")), "gzip") {
					pr.Out.Header.Set("Accept-Encoding", "gzip")
				} else {
					pr.Out.Header.Del("Accept-Encoding")
				}
			}
		},
		Transport:     cfg.Transport,
		BufferPool:    &bufferPool{},
		FlushInterval: -1, // Stream bodies as they arrive, so media isn't held back.
		ModifyResponse: func(resp *http.Response) error {
			if cfg.Capturer != nil {
				cfg.Capturer.Capture(resp)
			}

			result, _ := resp.Request.Context().Value(resultKey{}).(*reply)
			if result != nil {
				result.status, result.contentType, result.headersAt = resp.StatusCode, resp.Header.Get("Content-Type"), time.Now()
			}

			if cfg.Engine.WillRewrite(resp.Request) {
				if rewrite := cfg.Engine.RewriteResponse(resp.Request.Context(), resp.Request, resp); result != nil {
					result.rewrite = rewrite
				}
			}

			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			cfg.Log.WarnContext(req.Context(), "upstream request failed", "host", req.Host, "path", req.URL.Path, "err", err)
			w.WriteHeader(http.StatusBadGateway)
		},
		ErrorLog: slog.NewLogLogger(cfg.Log.Handler(), slog.LevelDebug),
	}

	return &Proxy{
		cfg: cfg,
		tlsConfig: &tls.Config{
			GetCertificate: cfg.Certificates.GetCertificate,
			NextProtos:     []string{"h2", "http/1.1"},
			MinVersion:     tls.VersionTLS12,
		},
		upstream: upstream,
	}
}

// Serve accepts connections from ln until ctx is cancelled, then stops accepting and waits for open connections to finish.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener) error {
	intercepted := &connListener{conns: make(chan net.Conn), done: make(chan struct{}), addr: ln.Addr()}
	server := &http.Server{
		Handler:           http.HandlerFunc(p.serveHTTP),
		ReadHeaderTimeout: handshakeTimeout,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(p.cfg.Log.Handler(), slog.LevelDebug),
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}

	var wg sync.WaitGroup
	wg.Go(func() { _ = server.Serve(intercepted) })

	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()

	for {
		conn, err := ln.Accept()
		if err != nil {
			intercepted.Close()

			shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			if server.Shutdown(shutdownCtx) != nil {
				server.Close() // Connections still busy after the grace period are cut.
			}

			cancel()
			wg.Wait()

			if ctx.Err() != nil {
				return nil
			}

			return err
		}

		wg.Go(func() { p.handleConn(ctx, conn, intercepted) })
	}
}

// handleConn reads the client's server name and either hands the decrypted connection to the HTTP server or splices it to the real server.
func (p *Proxy) handleConn(ctx context.Context, conn net.Conn, intercepted *connListener) {
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	client, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
	if p.cfg.Proxies.Contains(client.Addr()) {
		proxied, err := readProxyHeader(conn)
		if err != nil {
			p.cfg.Log.WarnContext(ctx, "closing connection from a trusted proxy", "proxy", client.Addr(), "err", err)
			conn.Close()

			return
		}

		conn = proxied
		client, _ = netip.ParseAddrPort(conn.RemoteAddr().String())
	}

	if len(p.cfg.AllowedClients) > 0 && !p.cfg.AllowedClients.Contains(client.Addr()) {
		conn.Close()

		return
	}

	serverName, replay, err := readServerName(conn)
	if err != nil || serverName == "" {
		// Without a server name silencio can't tell where the client meant to go, so it can only hang up.
		p.cfg.Log.DebugContext(ctx, "closing connection without a server name", "client", conn.RemoteAddr(), "err", err)
		conn.Close()

		return
	}

	host := strings.TrimSuffix(strings.ToLower(serverName), ".")
	if host != p.cfg.CheckHost && !p.cfg.Domains.Contains(host) {
		_ = conn.SetReadDeadline(time.Time{})
		p.splice(ctx, replay, host)

		return
	}

	tlsConn := tls.Server(replay, p.tlsConfig)
	handshakeCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err = tlsConn.HandshakeContext(handshakeCtx)
	cancel()

	if err != nil {
		p.cfg.Log.DebugContext(ctx, "client rejected the handshake", "client", client.Addr(), "host", host, "err", err)
		conn.Close()

		return
	}

	_ = conn.SetReadDeadline(time.Time{})
	intercepted.hand(tlsConn)
}

// serveHTTP answers blocked requests itself and forwards the rest upstream.
func (p *Proxy) serveHTTP(w http.ResponseWriter, req *http.Request) {
	if p.cfg.CheckHost != "" && strings.EqualFold(hostWithoutPort(req.Host), p.cfg.CheckHost) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(http.StatusNoContent)

		return
	}

	// A connection decrypted for one host may carry requests for others (HTTP/2 coalescing, or a forged Host); 421 makes clients retry on their own connection (RFC 9110 §15.5.20) and keeps silencio from relaying to hosts it doesn't filter.
	if !p.cfg.Domains.Contains(strings.TrimSuffix(strings.ToLower(hostWithoutPort(req.Host)), ".")) {
		w.WriteHeader(http.StatusMisdirectedRequest)

		return
	}

	start := time.Now()
	event := activity.Event{Time: start, Kind: activity.KindHTTP, Host: hostWithoutPort(req.Host), Method: req.Method, Path: req.URL.Path, Proto: req.Proto, UserAgent: req.UserAgent()}
	if addr, err := netip.ParseAddrPort(req.RemoteAddr); err == nil {
		event.Client.IP = addr.Addr()
	}

	action, matched := p.cfg.Engine.ActionFor(req.Context(), req)
	if matched != nil {
		event.Rule, event.Ruleset = matched.Text, matched.Ruleset
	}

	switch action {
	case rule.Abort:
		event.Action = activity.Aborted
		p.record(event)
		panic(http.ErrAbortHandler) // Drops the HTTP/1 connection or resets the HTTP/2 stream, which clients treat as a network error.
	case rule.Block:
		w.WriteHeader(http.StatusNoContent)
		event.Action, event.Status = activity.Blocked, http.StatusNoContent
		event.DurationMs = time.Since(start).Milliseconds()
		p.record(event)

		return
	}

	answer := &reply{}
	p.upstream.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), resultKey{}, answer)))

	event.Action = activity.Allowed
	event.Status, event.ContentType = answer.status, answer.contentType
	if !answer.headersAt.IsZero() {
		event.UpstreamMs = answer.headersAt.Sub(start).Milliseconds()
	}

	if answer.rewrite.Removed > 0 {
		first := answer.rewrite.Applied[0].Rule
		event.Action, event.Removed = activity.Rewritten, answer.rewrite.Removed
		event.Rule, event.Ruleset = first.Text, first.Ruleset
		event.SizeBefore, event.SizeAfter = answer.rewrite.SizeBefore, answer.rewrite.SizeAfter
		for _, applied := range answer.rewrite.Applied {
			event.Applied = append(event.Applied, activity.AppliedRule{Rule: applied.Rule.Text, Ruleset: applied.Rule.Ruleset, Removed: applied.Removed})
		}
	}

	event.DurationMs = time.Since(start).Milliseconds()
	p.record(event)
}

// resultKey carries a reply from serveHTTP to the response hook that fills it.
type resultKey struct{}

// reply is what the upstream answered and what rewriting it did.
type reply struct {
	status      int
	contentType string
	headersAt   time.Time
	rewrite     engine.Rewrite
}

func (p *Proxy) record(event activity.Event) {
	if p.cfg.Recorder != nil {
		p.cfg.Recorder.Record(event)
	}
}

// splice connects conn straight to host's real server, replaying what was read, so silencio never decrypts it.
func (p *Proxy) splice(ctx context.Context, conn net.Conn, host string) {
	defer conn.Close()

	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	upstream, err := p.cfg.Dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(host, "443"))
	cancel()

	if err != nil {
		p.cfg.Log.WarnContext(ctx, "could not reach server for pass-through", "host", host, "err", err)

		return
	}

	defer upstream.Close()

	stop := context.AfterFunc(ctx, func() {
		conn.Close()
		upstream.Close()
	})
	defer stop()

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		_, _ = io.Copy(upstream, conn)
		upstream.Close()
	}()

	_, _ = io.Copy(conn, upstream)
	conn.Close()
	<-clientDone
}

// hostWithoutPort returns the host part of a Host header such as "example.com:443".
func hostWithoutPort(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}

	return hostport
}

// connListener is a net.Listener fed with connections the proxy has already decrypted, so http.Server can serve them.
type connListener struct {
	conns     chan net.Conn
	done      chan struct{}
	addr      net.Addr
	closeOnce sync.Once
}

// hand passes conn to the HTTP server, or closes it if the server has stopped.
func (l *connListener) hand(conn net.Conn) {
	select {
	case l.conns <- conn:
	case <-l.done:
		conn.Close()
	}
}

// Accept returns the next decrypted connection.
func (l *connListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops Accept from returning more connections.
func (l *connListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })

	return nil
}

// Addr returns the address of the listener the connections came from.
func (l *connListener) Addr() net.Addr {
	return l.addr
}

// bufferPool reuses the buffers ReverseProxy copies bodies through, as httputil.BufferPool is meant for; its zero value is ready to use.
type bufferPool struct{ pool sync.Pool }

func (b *bufferPool) Get() []byte {
	if buf, ok := b.pool.Get().(*[]byte); ok {
		return *buf
	}

	return make([]byte, 32<<10)
}

func (b *bufferPool) Put(buf []byte) { b.pool.Put(&buf) }

// errServerNameRead stops the handshake once the ClientHello has been read.
var errServerNameRead = errors.New("server name read")

// readServerName reads the ClientHello from conn and returns its server name and a connection that replays the bytes read.
func readServerName(conn net.Conn) (string, net.Conn, error) {
	var recorded bytes.Buffer
	var serverName string
	var sawHello bool
	err := tls.Server(readOnlyConn{Conn: conn, reader: io.TeeReader(conn, &recorded)}, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			serverName, sawHello = hello.ServerName, true

			return nil, errServerNameRead
		},
	}).Handshake()
	if !sawHello {
		return "", nil, err
	}

	return serverName, replayConn{Conn: conn, reader: io.MultiReader(&recorded, conn)}, nil
}

// readOnlyConn lets crypto/tls parse a ClientHello without anything being written back to the client.
type readOnlyConn struct {
	net.Conn
	reader io.Reader
}

func (c readOnlyConn) Read(p []byte) (int, error)  { return c.reader.Read(p) }
func (c readOnlyConn) Write(p []byte) (int, error) { return 0, io.ErrClosedPipe }

// replayConn returns the bytes already read before continuing with the underlying connection.
type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c replayConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
