// Package apiserver builds every component from the settings and runs them together, and is the only place that knows their concrete types.
package apiserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/apiserver/config"
	"github.com/technoamaniac/silencio/internal/capture"
	"github.com/technoamaniac/silencio/internal/certauthority"
	"github.com/technoamaniac/silencio/internal/core/recorder"
	"github.com/technoamaniac/silencio/internal/core/roster"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/dnsserver"
	"github.com/technoamaniac/silencio/internal/proxy"
	"github.com/technoamaniac/silencio/internal/resolver"
	"github.com/technoamaniac/silencio/internal/rulebook"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/services/devices"
	"github.com/technoamaniac/silencio/internal/services/metrics"
	"github.com/technoamaniac/silencio/internal/subscription"
	"github.com/technoamaniac/silencio/internal/webui"
)

// checkHost is a name under the private-use .internal domain that only silencio's DNS answers, so the setup page can test a device without touching any real or ad-like host.
const checkHost = "check.silencio.internal"

// Server is every component built and ready to run; Run serves until its context ends.
type Server struct {
	cfg       config.Config
	log       *slog.Logger
	version   string
	startedAt time.Time

	book          *rulebook.Rulebook
	subscriptions *subscription.Subscriber
	database      *db.Client
	deviceService devices.Service
	roster        *roster.Roster
	recorder      *recorder.Recorder
	metricService metrics.Service
	events        *activity.Log
	ca            *certauthority.Authority
	dialer        *resolver.Resolver
	capturer      proxy.Capturer
	sock          sockets
}

// New builds every component from cfg and opens the listening sockets; the caller must call Run, which closes the database when it returns.
func New(ctx context.Context, cfg config.Config, log *slog.Logger, version string) (_ *Server, err error) {
	if err := withDefaults(&cfg, "/etc/resolv.conf"); err != nil {
		return nil, err
	}

	startedAt := time.Now()
	loader := ruleset.NewLoader(builtinTransforms())
	subscriptionDir := filepath.Join(cfg.DataDir, "subscriptions")
	var book *rulebook.Rulebook // Set below, after the subscriber, whose changes reload it.
	// The subscriber comes first: it removes copies of subscriptions no longer configured, which the rulebook would otherwise still load.
	subscriptions, err := subscription.New(subscription.Config{
		URLs: cfg.Subscriptions, Dir: subscriptionDir, Interval: cfg.SubscriptionInterval, Log: log,
		Validate: func(body []byte) error {
			_, err := loader.Load("subscription", bytes.NewReader(body))

			return err
		},
		OnChange: func() { reload(book, log) },
	})
	if err != nil {
		return nil, err
	}

	book, err = rulebook.New(loader, log, rulebook.Dir{Path: cfg.RulesetDir, Source: ruleset.SourceFile}, rulebook.Dir{Path: subscriptionDir, Source: ruleset.SourceSubscription})
	if err != nil {
		return nil, err
	}

	if len(book.Rulesets()) == 0 && len(cfg.Subscriptions) == 0 {
		return nil, fmt.Errorf("no rulesets (*.txt) in %s and no SILENCIO_SUBSCRIPTIONS", cfg.RulesetDir)
	}

	zones := book.Hosts()

	ca, err := certauthority.LoadOrCreate(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("loading root certificate: %w", err)
	}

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
	counts := recorder.New(database, log)
	deviceService := devices.New(database)
	metricService := metrics.New(database, counts, deviceRoster)
	events := activity.New(deviceRoster, deviceRoster, counts)

	// Intercepted hosts are public servers, so local and private addresses are refused too: no request can make silencio reach into the network it serves.
	dialer, err := resolver.New(resolver.Config{Servers: cfg.UpstreamDNS, NeverDial: resolver.NeverDial(cfg.IPv4, cfg.IPv6)})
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
		log.Warn("saving every intercepted response to disk, including account data; turn off SILENCIO_CAPTURE_DIR when done", "dir", cfg.CaptureDir)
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
		"version", version, "env_file", cfg.EnvFile, "https", sock.proxy.Addr(), "dns", sock.dnsUDP.LocalAddr(), "web", sock.web.Addr(), "answer", cfg.IPv4, "upstream", cfg.UpstreamDNS,
		"rulesets", len(book.Rulesets()), "subscriptions", len(cfg.Subscriptions), "hosts", len(zones), "admin", cfg.AdminPassword != "")

	return &Server{
		cfg: cfg, log: log, version: version, startedAt: startedAt,
		book: book, subscriptions: subscriptions, database: database, roster: deviceRoster, recorder: counts, deviceService: deviceService, metricService: metricService, events: events, ca: ca, dialer: dialer, capturer: capturer, sock: sock,
	}, nil
}

// Run serves until ctx is cancelled or one component fails, then closes the database.
func (s *Server) Run(ctx context.Context) error {
	defer s.database.Close()

	cfg, log := s.cfg, s.log
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	services := []func() error{
		func() error {
			return proxy.New(proxy.Config{
				CheckHost:      checkHost,
				Engine:         s.book,
				Certificates:   s.ca,
				Domains:        s.book,
				Recorder:       s.events,
				Capturer:       s.capturer,
				Dialer:         s.dialer,
				AllowedClients: cfg.AllowedClients,
				Proxies:        cfg.HTTPSProxies,
				Log:            log,
			}).Serve(ctx, s.sock.proxy)
		},
		func() error {
			return dnsserver.New(dnsserver.Config{Domains: withHost{s.book, checkHost}, IPv4: cfg.IPv4, IPv6: cfg.IPv6, Upstream: cfg.UpstreamDNS, Recorder: s.events, Resolver: s.dialer, AllowedClients: cfg.AllowedClients, Log: log}).Serve(ctx, s.sock.dnsUDP, s.sock.dnsTCP)
		},
		func() error {
			return webui.New(webui.Config{
				Version:        s.version,
				StartedAt:      s.startedAt,
				IP:             cfg.IPv4,
				Root:           s.ca.Root(),
				CheckHost:      checkHost,
				Names:          cfg.WebHosts,
				Proxies:        cfg.WebProxies,
				AllowedClients: cfg.AllowedClients,
				Rules:          s.book,
				AdminPassword:  cfg.AdminPassword,
				Activity:       s.events,
				Metrics:        s.metricService,
				Devices:        s.deviceService,
				Hostnames:      s.roster,
				Subscriptions:  s.subscriptions,
				Log:            log,
			}).Serve(ctx, s.sock.web)
		},
		func() error {
			hangups := make(chan os.Signal, 1)
			signal.Notify(hangups, syscall.SIGHUP)
			defer signal.Stop(hangups)

			for {
				select {
				case <-hangups:
					reload(s.book, s.log)
				case <-ctx.Done():
					return nil
				}
			}
		},
		func() error {
			s.subscriptions.Run(ctx)

			return nil
		},
		func() error {
			s.roster.Run(ctx)

			return nil
		},
		func() error {
			s.recorder.Run(ctx)

			return nil
		},
	}

	errs := make(chan error, len(services))
	for _, run := range services {
		go func() { errs <- run() }()
	}

	// The first service to stop takes the others down with it.
	err := <-errs
	cancel()
	for range len(services) - 1 {
		err = errors.Join(err, <-errs)
	}

	return err
}

// sockets are the listening sockets every service serves on.
type sockets struct {
	proxy, dnsTCP, web net.Listener
	dnsUDP             net.PacketConn
}

// listen opens every socket, closing those already open if one fails.
func listen(cfg config.Config, webCert tls.Certificate) (s sockets, err error) {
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
	if s.dnsUDP, err = net.ListenPacket("udp", cfg.DNSAddr); err != nil {
		return s, err
	}

	opened = append(opened, s.dnsUDP)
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
	hosts interface{ Contains(string) bool }
	extra string
}

func (w withHost) Contains(host string) bool {
	return host == w.extra || w.hosts.Contains(host)
}

// reload loads the rulesets again, keeping the current ones if the new ones are invalid.
func reload(book *rulebook.Rulebook, log *slog.Logger) {
	if err := book.Reload(); err != nil {
		log.Error("could not reload rulesets, keeping the previous ones", "err", err)

		return
	}

	log.Info("reloaded rulesets", "rulesets", len(book.Rulesets()), "hosts", len(book.Hosts()))
}
