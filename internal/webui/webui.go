// Package webui serves the web UI, the root certificate download and the JSON API behind them on the local network.
package webui

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/iprange"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/rulebook"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/services/metrics"
	"github.com/technoamaniac/silencio/internal/subscription"
)

//go:embed static
var staticFiles embed.FS

// Stream replays recent activity and then follows it live.
type Stream interface {
	Subscribe(ctx context.Context, after int64) <-chan activity.Event
}

// Metrics adds up what silencio did over a range such as "24h", "7d" or "30d", and lists the devices seen.
type Metrics interface {
	Snapshot(ctx context.Context, input *metrics.SnapshotInput) (*metrics.Snapshot, error)
	GetDeviceActivity(ctx context.Context) ([]*metrics.DeviceActivity, error)
}

// Devices lists the devices seen and lets the admin forget them.
type Devices interface {
	GetDevices(ctx context.Context) ([]*models.Device, error)
	Delete(ctx context.Context, ip netip.Addr) error
}

// Hostnames says what a device's network calls it, or "" when it has no hostname.
type Hostnames interface {
	Name(ip netip.Addr) string
}

// Rules lists the loaded rulesets and says which of them intercept a host; both may change while silencio runs.
type Rules interface {
	Rulesets() []*ruleset.Ruleset
	HostCount() int
	Lookup(host string) []rulebook.Match
}

// Subscriptions reports how each subscribed ruleset URL was last checked, and checks them all on demand.
type Subscriptions interface {
	Status() []subscription.Status
	Update(ctx context.Context) bool // False when a check was already running.
}

// Config holds what the web UI shows; an empty AdminPassword turns the admin endpoints off.
type Config struct {
	Version        string
	StartedAt      time.Time
	IP             netip.Addr // The address devices use as their DNS server.
	Root           *x509.Certificate
	CheckHost      string // A name only silencio's DNS answers and whose HTTPS the proxy answers, so the page can test DNS and trust together.
	Rules          Rules
	Names          []string    // When set, the only host names the web UI answers to; otherwise it answers to IP addresses and localhost.
	Proxies        iprange.Set // Reverse proxies whose X-Forwarded-For is believed when telling devices apart.
	AllowedClients iprange.Set // The only client addresses served, read through trusted Proxies; empty serves everyone.
	AdminPassword  string
	Activity       Stream
	Metrics        Metrics
	Devices        Devices
	Hostnames      Hostnames
	Subscriptions  Subscriptions
	Log            *slog.Logger
}

// Server serves the web UI and its API; it is an http.Handler and safe for concurrent use.
type Server struct {
	cfg      Config
	routes   *http.ServeMux
	sessions *sessions
}

// New returns a Server for cfg.
func New(cfg Config) *Server {
	s := &Server{cfg: cfg, routes: http.NewServeMux(), sessions: newSessions(cfg.AdminPassword)}
	static, err := fs.Sub(staticFiles, "static")
	if err != nil {
		panic(err) // The embedded directory always exists.
	}

	s.routes.Handle("GET /", http.FileServerFS(static))
	s.routes.HandleFunc("GET /ca.crt", s.serveRoot)
	s.routes.HandleFunc("GET /api/status", s.serveStatus)
	s.routes.HandleFunc("GET /api/metrics", s.serveMetrics)
	s.routes.HandleFunc("GET /api/rulesets", s.serveRulesets)
	s.routes.HandleFunc("GET /api/check", s.serveCheck)
	s.routes.HandleFunc("POST /api/session", s.signIn)
	s.routes.HandleFunc("DELETE /api/session", s.signOut)
	s.routes.HandleFunc("GET /api/events", s.requireAdmin(s.serveEvents))
	s.routes.HandleFunc("GET /api/devices", s.requireAdmin(s.serveDevices))
	s.routes.HandleFunc("DELETE /api/devices/{ip}", s.requireAdmin(s.deleteDevice))
	s.routes.HandleFunc("GET /api/subscriptions", s.requireAdmin(s.serveSubscriptions))
	s.routes.HandleFunc("POST /api/subscriptions/update", s.requireAdmin(s.updateSubscriptions))

	return s
}

// Serve answers requests on listener, which should already speak TLS, until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	server := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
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
	if len(s.cfg.AllowedClients) > 0 && !s.cfg.AllowedClients.Contains(s.clientAddr(req)) {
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
		allowed = slices.ContainsFunc(s.cfg.Names, func(name string) bool { return strings.EqualFold(name, host) })
	}

	if !allowed {
		http.Error(w, "open this page by the server's IP address or a configured name", http.StatusMisdirectedRequest)

		return
	}

	header := w.Header()
	header.Set("Content-Security-Policy", fmt.Sprintf("default-src 'self'; connect-src 'self' https://%[1]s; img-src 'self' data:; frame-ancestors 'none'", s.cfg.CheckHost))
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
	s.routes.ServeHTTP(w, req)
}

// serveRoot sends the root certificate in DER form, which every platform's installer accepts.
func (s *Server) serveRoot(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="silencio-root.crt"`)
	_, _ = w.Write(s.cfg.Root.Raw)
}

// serveStatus reports what every page needs, and whether the caller is the admin.
func (s *Server) serveStatus(w http.ResponseWriter, req *http.Request) {
	type certificate struct {
		SHA256  string    `json:"sha256"`
		Expires time.Time `json:"expires"`
	}
	type admin struct {
		Configured bool `json:"configured"`
		SignedIn   bool `json:"signedIn"`
	}
	fingerprint := sha256.Sum256(s.cfg.Root.Raw)
	writeJSON(w, struct {
		Version     string      `json:"version"`
		StartedAt   time.Time   `json:"startedAt"`
		IP          string      `json:"ip"`
		CheckHost   string      `json:"checkHost"`
		Certificate certificate `json:"certificate"`
		Admin       admin       `json:"admin"`
	}{
		Version:     s.cfg.Version,
		StartedAt:   s.cfg.StartedAt.UTC(),
		IP:          s.cfg.IP.String(),
		CheckHost:   s.cfg.CheckHost,
		Certificate: certificate{SHA256: strings.ReplaceAll(fmt.Sprintf("% X", fingerprint[:]), " ", ":"), Expires: s.cfg.Root.NotAfter.UTC()},
		Admin:       admin{Configured: s.sessions.enabled, SignedIn: s.sessions.signedIn(req)},
	})
}
