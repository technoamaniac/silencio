// Package apiserver builds every component from the settings and runs them together, and is the only place that knows their concrete types.
package apiserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/api"
	"github.com/technoamaniac/silencio/internal/apiserver/config"
	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/capture"
	"github.com/technoamaniac/silencio/internal/certauthority"
	"github.com/technoamaniac/silencio/internal/core/recorder"
	"github.com/technoamaniac/silencio/internal/core/remoterulesets"
	"github.com/technoamaniac/silencio/internal/core/roster"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/dnsserver"
	"github.com/technoamaniac/silencio/internal/library"
	"github.com/technoamaniac/silencio/internal/limiter"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/proxy"
	"github.com/technoamaniac/silencio/internal/resolver"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/ruleset/source"
	"github.com/technoamaniac/silencio/internal/services"
	"github.com/technoamaniac/silencio/internal/webui"
)

// checkHost is a name under the private-use .internal domain that only silencio's DNS answers, so the setup page can test a device without touching any real or ad-like host.
const checkHost = "check.silencio.internal"

// Server is silencio built and ready to run; it holds only what Run needs, as every component is built once in New and handed to those that use it.
type Server struct {
	database *db.Client
	serve    []func(ctx context.Context) error // What Run runs: each returns when its context ends or it fails.
}

// New builds every component from cfg and opens the listening sockets; the caller must call Run, which closes the database when it returns.
func New(ctx context.Context, cfg *config.Config, log *slog.Logger, version string) (_ *Server, err error) {
	if err := withDefaults(cfg, "/etc/resolv.conf"); err != nil {
		return nil, err
	}

	startedAt := time.Now()
	loader := ruleset.NewLoader(builtinTransforms())
	remoteDir := filepath.Join(cfg.RulesetDir, "remote")

	database, err := db.New(ctx, filepath.Join(cfg.DataDir, "silencio.db"))
	if err != nil {
		return nil, err
	}

	defer func() {
		if err != nil {
			database.Close()
		}
	}()

	deviceRoster := roster.New(database, log)

	var lib *library.Library // Set below, after the downloader, whose changes reload it.
	// The downloader comes first: it removes copies of remote rulesets no longer configured, which the library would otherwise still load.
	downloader, err := remoterulesets.New(ctx, &remoterulesets.Config{
		URLs: cfg.RemoteRulesets, TrustedURLs: cfg.TrustedRemoteRulesets, Dir: remoteDir, Interval: cfg.RemoteRefreshInterval, Loader: loader, DB: database, Log: log,
		OnChange: func() { reload(lib, log) },
	})
	if err != nil {
		return nil, err
	}

	lib, err = library.New(loader, deviceRoster, log, source.LocalRuleset{Path: cfg.RulesetDir}, source.RemoteRuleset{Path: remoteDir, IsTrusted: downloader.IsTrusted})
	if err != nil {
		return nil, err
	}

	if len(lib.Rulesets()) == 0 && len(cfg.RemoteRulesets)+len(cfg.TrustedRemoteRulesets) == 0 {
		return nil, fmt.Errorf("no rulesets (*.txt) in %s and no SILENCIO_REMOTE_RULESETS or SILENCIO_TRUSTED_REMOTE_RULESETS", cfg.RulesetDir)
	}

	zones := lib.Hosts()

	ca, err := certauthority.LoadOrCreate(cfg.DataDir, cfg.CAName)
	if err != nil {
		return nil, fmt.Errorf("loading root certificate: %w", err)
	}

	counts := recorder.New(database, log)
	feed := activity.New(deviceRoster, deviceRoster, counts)
	catalog := services.New(&services.Config{DB: database, Counts: counts, Library: lib, Remote: downloader, Activity: feed})

	if err = saveAdmin(ctx, database, cfg.AdminUsername, cfg.AdminPassword); err != nil {
		return nil, fmt.Errorf("SILENCIO_ADMIN_USERNAME or SILENCIO_ADMIN_PASSWORD: %w", err)
	}

	passwords, userSessions, authenticator := auth.NewUserAuthenticator(database), auth.NewUserSessionManager(database), auth.NewAuthenticator(database)

	// Intercepted hosts are public servers, so local and private addresses are refused too: no request can make silencio reach into the network it serves.
	dialer, err := resolver.New(&resolver.Config{Servers: cfg.UpstreamDNS, NeverDial: resolver.NeverDial(cfg.IPv4, cfg.IPv6)})
	if err != nil {
		return nil, err
	}

	if len(zones) > 0 {
		dialer.Check(ctx, zones[0], log)
	}

	var capturer proxy.Capturer
	if cfg.CaptureDir != "" {
		recorder, err := capture.New(cfg.CaptureDir, log)
		if err != nil {
			return nil, err
		}

		capturer = recorder
		log.Warn("saving every intercepted response to disk, including account data; turn off SILENCIO_CAPTURE_DIR when done", "dir", recorder.Dir())
	}

	webCert, err := webui.LoadCertificate(cfg.DataDir, cfg.IPv4, cfg.WebHosts, cfg.WebCert, cfg.WebKey)
	if err != nil {
		return nil, err
	}

	sock, err := listen(cfg, webCert)
	if err != nil {
		return nil, err
	}

	log.Info("silencio started",
		"version", version, "env_file", cfg.EnvFile, "https", sock.proxy.Addr(), "dns", sock.dnsUDP[0].LocalAddr(), "dns_sockets", len(sock.dnsUDP), "web", sock.web.Addr(), "answer", cfg.IPv4, "upstream", cfg.UpstreamDNS,
		"rulesets", len(lib.Rulesets()), "remote", len(cfg.RemoteRulesets)+len(cfg.TrustedRemoteRulesets), "hosts", len(zones))

	web := webui.New(&webui.Config{
		Root:           ca.Root(),
		CheckHost:      checkHost,
		Names:          cfg.WebHosts,
		Addrs:          []netip.Addr{cfg.IPv4, cfg.IPv6},
		Proxies:        cfg.WebProxies,
		AllowedClients: cfg.AllowedClients,
		API: api.New(&api.Config{
			Version:       version,
			StartedAt:     startedAt,
			IP:            cfg.IPv4,
			Root:          ca.Root(),
			CheckHost:     checkHost,
			Proxies:       cfg.WebProxies,
			Passwords:     passwords,
			UserSessions:  userSessions,
			Authenticator: authenticator,
			Limiter:       perClient(cfg.APIRate),
			Services:      catalog,
			Log:           log,
		}),
		Log: log,
	})
	serve := []func(ctx context.Context) error{
		func(ctx context.Context) error {
			return proxy.New(&proxy.Config{
				CheckHost:      checkHost,
				CheckAnswer:    certauthority.Fingerprint(ca.Root()),
				IsCheckOrigin:  web.IsOrigin,
				Engine:         lib,
				Certificates:   ca,
				Domains:        lib,
				Recorder:       feed,
				Capturer:       capturer,
				Dialer:         dialer,
				Resolver:       dialer,
				AllowedClients: cfg.AllowedClients,
				Limiter:        perClient(cfg.HTTPSRate),
				Proxies:        cfg.HTTPSProxies,
				Log:            log,
			}).Serve(ctx, sock.proxy)
		},
		func(ctx context.Context) error {
			return dnsserver.New(&dnsserver.Config{Domains: withHost{lib, checkHost}, IPv4: cfg.IPv4, IPv6: cfg.IPv6, Upstream: cfg.UpstreamDNS, Recorder: feed, Resolver: dialer, AllowedClients: cfg.AllowedClients, Limiter: perClient(cfg.DNSRate), Log: log}).Serve(ctx, sock.dnsUDP, sock.dnsTCP)
		},
		func(ctx context.Context) error {
			return web.Serve(ctx, sock.web)
		},
		func(ctx context.Context) error {
			hangups := make(chan os.Signal, 1)
			signal.Notify(hangups, syscall.SIGHUP)
			defer signal.Stop(hangups)

			for {
				select {
				case <-hangups:
					reload(lib, log)
				case <-ctx.Done():
					return nil
				}
			}
		},
		func(ctx context.Context) error {
			downloader.Run(ctx)

			return nil
		},
		func(ctx context.Context) error {
			deviceRoster.Run(ctx)

			return nil
		},
		func(ctx context.Context) error {
			counts.Run(ctx)

			return nil
		},
	}

	return &Server{database: database, serve: serve}, nil
}

// Run serves until ctx is cancelled or one component fails, then closes the database.
func (s *Server) Run(ctx context.Context) error {
	defer s.database.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	errs := make(chan error, len(s.serve))
	for _, run := range s.serve {
		go func() { errs <- run(ctx) }()
	}

	// The first component to stop takes the others down with it.
	err := <-errs
	cancel()
	for range len(s.serve) - 1 {
		err = errors.Join(err, <-errs)
	}

	return err
}

// sockets are the listening sockets every service serves on.
type sockets struct {
	proxy, dnsTCP, web net.Listener
	dnsUDP             []net.PacketConn // All on one port.
}

// listen opens every socket, closing those already open if one fails.
func listen(cfg *config.Config, webCert tls.Certificate) (s sockets, err error) {
	var opened []io.Closer
	defer func() {
		if err != nil {
			for _, c := range opened {
				c.Close()
			}
		}
	}()

	if s.proxy, err = net.Listen("tcp", cfg.ProxyAddr); err != nil {
		return s, err
	}

	opened = append(opened, s.proxy)
	if s.dnsUDP, err = listenUDP(cfg.DNSAddr); err != nil {
		return s, err
	}

	for _, conn := range s.dnsUDP {
		opened = append(opened, conn)
	}

	if s.dnsTCP, err = net.Listen("tcp", cfg.DNSAddr); err != nil {
		return s, err
	}

	opened = append(opened, s.dnsTCP)
	if s.web, err = net.Listen("tcp", cfg.WebAddr); err != nil {
		return s, err
	}

	s.web = tls.NewListener(s.web, &tls.Config{Certificates: []tls.Certificate{webCert}, MinVersion: tls.VersionTLS12})

	return s, nil
}

// withHost is a set of intercepted hosts that also answers for one more name.
type withHost struct {
	hosts interface{ IsIntercepted(string) bool }
	extra string
}

func (w withHost) IsIntercepted(host string) bool {
	return host == w.extra || w.hosts.IsIntercepted(host)
}

// reload loads the rulesets again, keeping the current ones if the new ones are invalid.
func reload(lib *library.Library, log *slog.Logger) {
	if err := lib.Reload(); err != nil {
		log.Error("could not reload rulesets, keeping the previous ones", "err", err)

		return
	}

	log.Info("reloaded rulesets", "rulesets", len(lib.Rulesets()), "hosts", len(lib.Hosts()))
}

// saveAdmin makes the admin user, or gives the one saved the settings' name and password, so the settings always decide who the admin is; a new password ends the admin's sessions.
func saveAdmin(ctx context.Context, database *db.Client, username, password string) error {
	saved, err := database.Users.GetUsers(ctx)
	if err != nil {
		return err
	}

	admin := &models.User{ID: uuid.NewString()}
	for _, user := range saved {
		if user.Admin {
			admin = user

			break
		}
	}

	changed := !admin.IsPasswordValid(password)
	admin.Username, admin.Admin = username, true

	if changed {
		if err := admin.SetPassword(password); err != nil {
			return err
		}
	}

	if err := admin.Validate(); err != nil {
		return err
	}

	if _, err := database.Users.Update(ctx, admin); err != nil {
		return err
	}

	if changed {
		return database.Sessions.Delete(ctx, &db.DeleteSessionsInput{UserID: &admin.ID})
	}

	return nil
}

// perClient returns a limiter of perSecond requests a second to each client, with bursts of twice that, which allows everything when it is 0.
func perClient(perSecond int) *limiter.Limiter {
	return limiter.New(&limiter.Config{Rate: float64(perSecond), Burst: 2 * perSecond})
}
