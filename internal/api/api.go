// Package api is the JSON API: it builds a controller for each service it exposes, mounts their routes and limits each client and finds out who is calling.
package api

import (
	"crypto/x509"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/technoamaniac/silencio/internal/api/controllers"
	"github.com/technoamaniac/silencio/internal/api/middleware"
	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/iprange"
	"github.com/technoamaniac/silencio/internal/services"
)

// Config holds what the API reports and the services it calls.
type Config struct {
	Version       string
	StartedAt     time.Time
	IP            netip.Addr // The address devices use as their DNS server.
	Root          *x509.Certificate
	CheckHost     string      // A name only silencio's DNS answers and whose HTTPS the proxy answers, so the page can test DNS and trust together.
	Proxies       iprange.Set // Reverse proxies whose X-Forwarded-For is believed when telling devices apart.
	Passwords     *auth.UserAuthenticator
	UserSessions  auth.UserSessionManager
	Authenticator auth.Authenticator
	Limiter       middleware.Limiter // How fast each client may make requests; over it, 429.
	Services      *services.Catalog
	Log           *slog.Logger
}

// API answers the requests under /api/; it is an http.Handler and safe for concurrent use.
type API struct {
	routes http.Handler
}

// New returns the API for cfg.
func New(cfg *Config) *API {
	mux := http.NewServeMux()
	controllers.NewSessions(cfg.Passwords, cfg.UserSessions, cfg.Proxies, cfg.Log).Register(mux)
	controllers.NewStatus(&controllers.StatusConfig{Version: cfg.Version, StartedAt: cfg.StartedAt, IP: cfg.IP, Root: cfg.Root, CheckHost: cfg.CheckHost}).Register(mux)
	controllers.NewDevices(cfg.Services, cfg.Log).Register(mux)
	controllers.NewMetrics(cfg.Services, cfg.Log).Register(mux)
	controllers.NewRulesets(cfg.Services.Rulesets, cfg.Log).Register(mux)
	controllers.NewLiveFeed(cfg.Services.LiveFeed, cfg.Log).Register(mux)
	controllers.NewBypasses(cfg.Services.Bypasses, cfg.Log).Register(mux)

	return &API{routes: middleware.Limit(cfg.Limiter, cfg.Proxies, middleware.Authenticate(cfg.Authenticator, cfg.UserSessions, cfg.Log, mux))}
}

// ServeHTTP routes the request to its endpoint.
func (a *API) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	a.routes.ServeHTTP(w, req)
}
