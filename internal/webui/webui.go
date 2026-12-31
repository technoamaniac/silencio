// Package webui serves the web UI and the root certificate download, and mounts the JSON API, on the local network.
package webui

import (
	"context"
	"crypto/x509"
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/technoamaniac/silencio/internal/iprange"
)

//go:embed static
var staticFiles embed.FS

// Config holds what the web UI serves and who may reach it; API answers everything under /api/.
type Config struct {
	Root           *x509.Certificate
	CheckHost      string // A name only silencio's DNS answers and whose HTTPS the proxy answers, so the page can test DNS and trust together.
	API            http.Handler
	Names          []string     // When set, the only host names the web UI answers to; otherwise it answers to IP addresses and localhost.
	Addrs          []netip.Addr // Silencio's own addresses, whose pages, beside local ones, may read what CheckHost answers when Names is empty.
	Proxies        iprange.Set  // Reverse proxies whose X-Forwarded-For is believed when telling devices apart.
	AllowedClients iprange.Set  // The only client addresses served, read through trusted Proxies; empty serves everyone.
	Log            *slog.Logger
}

// Server serves the web UI, the root certificate and the API; it is an http.Handler and safe for concurrent use.
type Server struct {
	cfg       *Config
	routes    *http.ServeMux
	protected http.Handler // The routes, refusing requests that change something and come from another site.
}

// New returns a Server for cfg.
func New(cfg *Config) *Server {
	s := &Server{cfg: cfg, routes: http.NewServeMux()}
	static, err := fs.Sub(staticFiles, "static")
	if err != nil {
		panic(err) // The embedded directory always exists.
	}

	s.routes.Handle("GET /", http.FileServerFS(static))
	s.routes.HandleFunc("GET /ca.crt", s.serveRoot)

	if cfg.API != nil {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
			s.routes.Handle(method+" /api/", cfg.API)
		}
	}

	s.protected = http.NewCrossOriginProtection().Handler(s.routes)

	return s
}

// Serve answers requests on listener, which should already speak TLS, until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	server := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute, // As the proxy, so idle keep-alive connections don't pile up.
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ErrorLog:          slog.NewLogLogger(s.cfg.Log.Handler(), slog.LevelDebug),
	}
	stop := context.AfterFunc(ctx, func() {
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()

		_ = server.Shutdown(shutdownCtx)
	})
	defer stop()

	if err := server.Serve(listener); err != http.ErrServerClosed {
		return err
	}

	return nil
}

// ServeHTTP answers only requests addressed to a configured name or, when none is configured, to an IP or localhost, which defeats DNS rebinding from other websites.
func (s *Server) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if len(s.cfg.AllowedClients) > 0 && !s.cfg.AllowedClients.HasAddr(s.cfg.Proxies.ClientAddr(req)) {
		http.Error(w, "silencio serves only devices on its own network", http.StatusForbidden)

		return
	}

	host := req.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}

	allowed := host == "localhost"
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		allowed = true
	}

	if len(s.cfg.Names) > 0 {
		allowed = s.isName(host)
	}

	if !allowed {
		http.Error(w, "open this page by the server's IP address or a configured name", http.StatusMisdirectedRequest)

		return
	}

	header := w.Header()
	header.Set("Content-Security-Policy", fmt.Sprintf("default-src 'self'; connect-src 'self' https://%[1]s; img-src 'self' data:; frame-ancestors 'none'", s.cfg.CheckHost))
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
	s.protected.ServeHTTP(w, req)
}

// IsOrigin reports whether origin is one of this web UI's pages: at a configured name or, when none is, at localhost, a local address or one of Addrs.
func (s *Server) IsOrigin(origin string) bool {
	page, err := url.Parse(origin)
	if err != nil || page.Scheme != "https" {
		return false
	}

	if len(s.cfg.Names) > 0 {
		return s.isName(page.Hostname())
	}

	addr, err := netip.ParseAddr(page.Hostname())
	if err != nil {
		return page.Hostname() == "localhost"
	}

	return iprange.Local().HasAddr(addr) || slices.Contains(s.cfg.Addrs, addr.Unmap())
}

// isName reports whether host is one of the configured names, in any case.
func (s *Server) isName(host string) bool {
	return slices.ContainsFunc(s.cfg.Names, func(name string) bool { return strings.EqualFold(name, host) })
}

// serveRoot sends the root certificate in DER form, which every platform's installer accepts.
func (s *Server) serveRoot(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="silencio-root.crt"`)
	_, _ = w.Write(s.cfg.Root.Raw)
}
