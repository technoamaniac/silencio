// Package proxy terminates TLS for intercepted hosts, applies the engine to each request, and forwards to the real server.
package proxy

import (
	"cmp"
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
	"github.com/technoamaniac/silencio/internal/limiter"
	"github.com/technoamaniac/silencio/internal/limits"
	"github.com/technoamaniac/silencio/internal/rule"
)

const (
	handshakeTimeout = 10 * time.Second
	dialTimeout      = 10 * time.Second
	// How often a connection passed through for a bypassing device checks that the bypass lasts, so ending one closes it.
	bypassCheckInterval = 10 * time.Second
)

// Engine decides what happens to each request and its response.
type Engine interface {
	Decide(ctx context.Context, req *http.Request) engine.Decision
}

// Recorder is told what the proxy did for each request; it must not block.
type Recorder interface {
	Record(activity.Event)
}

// CertificateAuthority issues the certificate silencio presents for a client's server name.
type CertificateAuthority interface {
	GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
}

// Domains reports whether silencio intercepts a host, or did until a recent reload.
type Domains interface {
	IsIntercepted(host string) bool
	WasIntercepted(host string) bool
}

// Dialer connects to a host's real address, which must not come from the resolver that forwards to silencio.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Resolver reports whether the upstream DNS blocks a host.
type Resolver interface {
	LookupSinkhole(ctx context.Context, host string) ([]netip.Addr, bool)
}

// Capturer saves responses for debugging rulesets, and must leave resp readable.
type Capturer interface {
	Capture(resp *http.Response)
}

// Limiter says whether a client may make another request now.
type Limiter interface {
	Allow(client netip.Addr) bool
}

// Bypasser says whether the admin has a client bypass silencio.
type Bypasser interface {
	IsBypassed(client netip.Addr) bool
}

// Config holds what a Proxy needs; Recorder, Capturer, Resolver, Bypasser, CheckHost, CheckAnswer, IsCheckOrigin, AllowedClients and Proxies may be empty, and Transport defaults to HTTPS through Dialer.
type Config struct {
	CheckHost      string                   // A host the proxy always intercepts and answers itself, so the setup page can test whether a device trusts the root.
	CheckAnswer    string                   // What CheckHost answers with, so the page can tell this silencio from another one the device uses.
	IsCheckOrigin  func(origin string) bool // Whether a page from origin may read CheckAnswer, which identifies this silencio, so other sites can't; nil lets none.
	Engine         Engine
	Certificates   CertificateAuthority
	Domains        Domains
	Recorder       Recorder
	Capturer       Capturer
	Dialer         Dialer
	Resolver       Resolver // When set, a connection for a host the upstream DNS blocks is hung up on before the handshake, as the block itself would fail it.
	Transport      http.RoundTripper
	AllowedClients iprange.Set // The only source addresses served; empty serves everyone.
	Limiter        Limiter     // When set, a client over its limit of new connections is hung up on.
	Proxies        iprange.Set // Proxies whose connections must start with a PROXY protocol header naming the real client.
	Bypasser       Bypasser    // When set, the connections of a client bypassing silencio are passed through, and requests on those already decrypted go out untouched.
	Log            *slog.Logger

	maxConns             int // Tests lower these from the limits of the same names.
	maxClientConns       int
	rewriteBuffers       int64
	clientRewriteBuffers int64
}

// Proxy accepts TLS connections meant for real servers and either intercepts or splices them.
type Proxy struct {
	cfg       *Config
	tlsConfig *tls.Config
	upstream  *httputil.ReverseProxy
	conns     *limiter.Conns[*engine.Budget] // Connections held, and each client's share of the memory for rewriting.
	budget    *engine.Budget                 // The memory for rewriting that every client's share is part of.
}

// New returns a Proxy for cfg, which it fills in and keeps, so the caller must not change it afterwards.
func New(cfg *Config) *Proxy {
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
			if cfg.Capturer != nil || replyTo(pr.In).decision.IsRewritable() {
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

			result := replyTo(resp.Request)
			result.status, result.contentType, result.headersAt = resp.StatusCode, resp.Header.Get("Content-Type"), time.Now()
			result.rewrite = result.decision.RewriteResponse(resp.Request.Context(), resp.Request, resp, result.budget)

			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			// A client that gave up on its request, as players do when seeking, hasn't seen anything fail, as Caddy's reverse proxy treats it.
			if errors.Is(err, context.Canceled) {
				return
			}

			cfg.Log.WarnContext(req.Context(), "upstream request failed", "host", req.Host, "path", req.URL.Path, "err", err)
			w.WriteHeader(http.StatusBadGateway)
		},
		ErrorLog: slog.NewLogLogger(cfg.Log.Handler(), slog.LevelDebug),
	}

	budget := engine.NewBudget(cmp.Or(cfg.rewriteBuffers, limits.RewriteBuffers), nil)
	clientBudget := cmp.Or(cfg.clientRewriteBuffers, limits.RewriteBuffersPerClient)

	return &Proxy{
		cfg: cfg,
		tlsConfig: &tls.Config{
			GetCertificate: cfg.Certificates.GetCertificate,
			NextProtos:     []string{"h2", "http/1.1"},
			MinVersion:     tls.VersionTLS12,
		},
		upstream: upstream,
		conns: limiter.NewConns(
			cmp.Or(cfg.maxConns, limits.ProxyConnections),
			cmp.Or(cfg.maxClientConns, limits.ProxyConnectionsPerClient),
			func() *engine.Budget { return engine.NewBudget(clientBudget, budget) },
		),
		budget: budget,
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

		// Past the most connections held at once, a new one is closed before anything is read, which clients take for the network failing.
		held, ok := p.conns.Hold(conn)
		if !ok {
			p.cfg.Log.DebugContext(ctx, "closing connection over the most held at once", "client", conn.RemoteAddr())
			conn.Close()

			continue
		}

		wg.Go(func() { p.handleConn(ctx, held, intercepted) })
	}
}

// handleConn reads the client's server name and either hands the decrypted connection to the HTTP server or splices it to the real server.
func (p *Proxy) handleConn(ctx context.Context, held *limiter.Held[*engine.Budget], intercepted *connListener) {
	var conn net.Conn = held
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	client, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
	if p.cfg.Proxies.HasAddr(client.Addr()) {
		proxied, err := readProxyHeader(conn)
		if err != nil {
			p.cfg.Log.WarnContext(ctx, "closing connection from a trusted proxy", "proxy", client.Addr(), "err", err)
			conn.Close()

			return
		}

		conn = proxied
		client, _ = netip.ParseAddrPort(conn.RemoteAddr().String())
	}

	if len(p.cfg.AllowedClients) > 0 && !p.cfg.AllowedClients.HasAddr(client.Addr()) {
		conn.Close()

		return
	}

	if p.cfg.Limiter != nil && !p.cfg.Limiter.Allow(client.Addr()) {
		p.cfg.Log.DebugContext(ctx, "closing connection over the limit", "client", client.Addr())
		conn.Close()

		return
	}

	if !held.Claim(client.Addr()) {
		p.cfg.Log.DebugContext(ctx, "closing connection over the most one client holds at once", "client", client.Addr())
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
	if host != p.cfg.CheckHost && !p.cfg.Domains.IsIntercepted(host) {
		// Only a host silencio stopped intercepting is passed through, for devices still holding its address; any other would make silencio an open relay, so it is refused, as sniproxy forwards only the hosts in its table.
		if !p.cfg.Domains.WasIntercepted(host) {
			p.cfg.Log.DebugContext(ctx, "closing connection for a host silencio doesn't intercept", "client", client.Addr(), "host", host)
			conn.Close()

			return
		}

		_ = conn.SetReadDeadline(time.Time{})
		p.splice(ctx, replay, host)

		return
	}

	// A device still holding silencio's address for a host the upstream has since blocked gets the failure the block would give it.
	if host != p.cfg.CheckHost && p.cfg.Resolver != nil {
		lookupCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		_, blocked := p.cfg.Resolver.LookupSinkhole(lookupCtx, host)
		cancel()

		if blocked {
			p.cfg.Log.DebugContext(ctx, "closing connection for a host the upstream DNS blocks", "client", client.Addr(), "host", host)
			conn.Close()

			return
		}
	}

	// A device bypassing silencio but still holding its address gets the real server, as it would have had from DNS.
	if host != p.cfg.CheckHost && p.isBypassed(client.Addr()) {
		_ = conn.SetReadDeadline(time.Time{})
		bypassCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			p.cancelWhenBypassEnds(bypassCtx, cancel, client.Addr())
		}()
		p.splice(bypassCtx, replay, host)
		cancel()
		<-done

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
		if origin := req.Header.Get("Origin"); p.cfg.IsCheckOrigin != nil && p.cfg.IsCheckOrigin(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}

		w.Header().Set("Vary", "Origin")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, p.cfg.CheckAnswer)

		return
	}

	// A connection decrypted for one host may carry requests for others (HTTP/2 coalescing, or a forged Host); 421 makes clients retry on their own connection (RFC 9110 §15.5.20) and keeps silencio from relaying to hosts it doesn't filter.
	host := strings.TrimSuffix(strings.ToLower(hostWithoutPort(req.Host)), ".")
	if !p.cfg.Domains.IsIntercepted(host) {
		w.WriteHeader(http.StatusMisdirectedRequest)

		return
	}

	start := time.Now()
	event := activity.Event{Time: start, Kind: activity.KindHTTP, Host: host, Method: req.Method, Path: req.URL.Path, Proto: req.Proto, UserAgent: req.UserAgent()}
	if addr, err := netip.ParseAddrPort(req.RemoteAddr); err == nil {
		event.Client.IP = addr.Addr()
	}

	// A connection decrypted before its device began bypassing silencio carries its later requests out untouched, so the bypass starts at once.
	var decision engine.Decision
	if !p.isBypassed(event.Client.IP) {
		decision = p.cfg.Engine.Decide(req.Context(), req)
	}

	if decision.Rule != nil {
		event.Rule, event.Ruleset = decision.Rule.Text, decision.Rule.Ruleset
	}

	switch decision.Action {
	case rule.Abort:
		event.Action = activity.HTTPAborted
		p.record(event)
		panic(http.ErrAbortHandler) // Drops the HTTP/1 connection or resets the HTTP/2 stream, which clients treat as a network error.
	case rule.Block:
		w.WriteHeader(http.StatusNoContent)
		event.Action, event.Status = activity.HTTPBlocked, http.StatusNoContent
		event.DurationMs = time.Since(start).Milliseconds()
		p.record(event)

		return
	}

	answer := &reply{decision: decision}
	if decision.IsRewritable() {
		answer.budget = p.budget
		if share, ok := p.conns.Value(event.Client.IP); ok {
			answer.budget = share
		}
	}
	p.upstream.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), resultKey{}, answer)))

	event.Action = activity.HTTPAllowed
	event.Status, event.ContentType = answer.status, answer.contentType
	if !answer.headersAt.IsZero() {
		event.UpstreamMs = answer.headersAt.Sub(start).Milliseconds()
	}

	for _, run := range answer.rewrite.Runs {
		event.RewriteRules = append(event.RewriteRules, activity.RewriteRule{Rule: run.Rule.Text, Ruleset: run.Rule.Ruleset, Removed: run.Removed, Failed: run.Failed})
	}

	if answer.rewrite.Removed > 0 {
		event.Action, event.Removed = activity.HTTPRewritten, answer.rewrite.Removed
		event.SizeBefore, event.SizeAfter = answer.rewrite.SizeBefore, answer.rewrite.SizeAfter
	}

	event.DurationMs = time.Since(start).Milliseconds()
	p.record(event)
}

// resultKey carries a reply from serveHTTP to the hooks that read its decision and fill in the rest.
type resultKey struct{}

// reply is what was decided for a request, what the upstream answered and what rewriting it did.
type reply struct {
	decision    engine.Decision
	budget      *engine.Budget // The client's share of the memory for rewriting, if the decision rewrites.
	status      int
	contentType string
	headersAt   time.Time
	rewrite     engine.Rewrite
}

// replyTo returns the reply serveHTTP made for req, or an empty one for a request it didn't.
func replyTo(req *http.Request) *reply {
	if r, ok := req.Context().Value(resultKey{}).(*reply); ok {
		return r
	}

	return &reply{}
}

// isBypassed reports whether client bypasses silencio.
// cancelWhenBypassEnds calls cancel once client no longer bypasses silencio, or returns when ctx ends.
func (p *Proxy) cancelWhenBypassEnds(ctx context.Context, cancel context.CancelFunc, client netip.Addr) {
	ticker := time.NewTicker(bypassCheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !p.isBypassed(client) {
				cancel()

				return
			}
		}
	}
}

func (p *Proxy) isBypassed(client netip.Addr) bool {
	return p.cfg.Bypasser != nil && p.cfg.Bypasser.IsBypassed(client)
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
		// Shutting down cancels a dial on purpose, which is nothing to warn about.
		if !errors.Is(err, context.Canceled) {
			p.cfg.Log.WarnContext(ctx, "could not reach server for pass-through", "host", host, "err", err)
		}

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
