package main

import (
	"bytes"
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
	"slices"
	"syscall"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/capture"
	"github.com/technoamaniac/silencio/internal/certauthority"
	"github.com/technoamaniac/silencio/internal/clients"
	"github.com/technoamaniac/silencio/internal/config"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/dnsserver"
	"github.com/technoamaniac/silencio/internal/iprange"
	"github.com/technoamaniac/silencio/internal/metrics"
	"github.com/technoamaniac/silencio/internal/proxy"
	"github.com/technoamaniac/silencio/internal/resolver"
	"github.com/technoamaniac/silencio/internal/rulebook"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/subscription"
	"github.com/technoamaniac/silencio/internal/webui"
)

// checkHost is a name under the private-use .internal domain that only silencio's DNS answers, so the setup page can test a device without touching any real or ad-like host.
const checkHost = "check.silencio.internal"

// serve builds every component from cfg and runs the listeners until ctx is cancelled or one of them fails.
func serve(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	startedAt := time.Now()
	loader := ruleset.NewLoader(builtinTransforms())
	subscriptionDir := filepath.Join(cfg.DataDir, "subscriptions")
	// The subscriber comes first: it removes copies of subscriptions no longer configured, which the rulebook would otherwise still load.
	var book *rulebook.Rulebook
	subscriptions, err := subscription.New(subscription.Config{
		URLs: cfg.Subscriptions, Dir: subscriptionDir, Interval: cfg.SubscriptionInterval, Log: log,
		Validate: func(body []byte) error {
			_, err := loader.Load("subscription", bytes.NewReader(body))

			return err
		},
		OnChange: func() { reload(book, log) },
	})
	if err != nil {
		return err
	}

	book, err = rulebook.New(loader, log, rulebook.Dir{Path: cfg.RulesetDir, Source: ruleset.SourceFile}, rulebook.Dir{Path: subscriptionDir, Source: ruleset.SourceSubscription})
	if err != nil {
		return err
	}

	if len(book.Rulesets()) == 0 && len(cfg.Subscriptions) == 0 {
		return fmt.Errorf("no rulesets (*.txt) in %s and no SILENCIO_SUBSCRIPTIONS", cfg.RulesetDir)
	}

	zones := book.Hosts()

	ca, err := certauthority.LoadOrCreate(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("loading root certificate: %w", err)
	}

	conn, err := db.Open(ctx, filepath.Join(cfg.DataDir, "silencio.db"))
	if err != nil {
		return err
	}

	defer conn.Close()

	devices, err := clients.New(ctx, clients.Config{DB: conn})
	if err != nil {
		return fmt.Errorf("loading device names: %w", err)
	}

	counts := metrics.New(metrics.Config{DB: conn, Log: log})
	events := activity.New(devices, devices, counts)

	// Intercepted hosts are public servers, so local and private addresses are refused too: no request can make silencio reach into the network it serves.
	neverDial := append(iprange.Local(), netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("::/128"), netip.PrefixFrom(cfg.IPv4, cfg.IPv4.BitLen()))
	if cfg.IPv6.IsValid() {
		neverDial = append(neverDial, netip.PrefixFrom(cfg.IPv6, cfg.IPv6.BitLen()))
	}

	realAddresses, err := resolver.New(resolver.Config{Servers: cfg.UpstreamDNS, NeverDial: neverDial})
	if err != nil {
		return err
	}

	// Looking up an intercepted host at startup catches an unreachable upstream, or one that still forwards that host to silencio.
	if len(zones) > 0 {
		checkCtx, cancelCheck := context.WithTimeout(ctx, 5*time.Second)
		addrs, err := realAddresses.LookupHost(checkCtx, zones[0])
		cancelCheck()

		looped := slices.ContainsFunc(addrs, neverDial.Contains)
		var notFound *net.DNSError
		switch {
		case errors.As(err, &notFound) && notFound.IsNotFound:
		case err != nil:
			log.Warn("upstream DNS isn't answering; set SILENCIO_UPSTREAM_DNS to your network's DNS server", "upstream", cfg.UpstreamDNS, "err", err)
		case looped:
			log.Warn("upstream DNS answers an intercepted host with silencio's own address, a local address or a sinkhole; stop forwarding these hosts to silencio on your network resolver",
				"upstream", cfg.UpstreamDNS, "host", zones[0], "answer", addrs)
		}
	}

	var capturer proxy.Capturer
	if cfg.CaptureDir != "" {
		recorder, err := capture.New(cfg.CaptureDir, log)
		if err != nil {
			return err
		}

		capturer = recorder
		log.Warn("saving every intercepted response to disk, including account data; turn off SILENCIO_CAPTURE_DIR when done", "dir", cfg.CaptureDir)
	}

	webCert, err := webui.LoadCertificate(cfg.DataDir, cfg.IPv4, cfg.WebHosts, cfg.WebCert, cfg.WebKey)
	if err != nil {
		return err
	}

	sock, err := listen(cfg, webCert)
	if err != nil {
		return err
	}

	log.Info("silencio started",
		"version", version, "env_file", cfg.EnvFile, "https", sock.proxy.Addr(), "dns", sock.dnsUDP.LocalAddr(), "web", sock.web.Addr(), "answer", cfg.IPv4, "upstream", cfg.UpstreamDNS,
		"rulesets", len(book.Rulesets()), "subscriptions", len(cfg.Subscriptions), "hosts", len(zones), "admin", cfg.AdminPassword != "")

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	services := []func() error{
		func() error {
			return proxy.New(proxy.Config{
				CheckHost:      checkHost,
				Engine:         book,
				Certificates:   ca,
				Domains:        book,
				Recorder:       events,
				Capturer:       capturer,
				Dialer:         realAddresses,
				AllowedClients: cfg.AllowedClients,
				Proxies:        cfg.HTTPSProxies,
				Log:            log,
			}).Serve(ctx, sock.proxy)
		},
		func() error {
			return dnsserver.New(dnsserver.Config{Domains: withHost{book, checkHost}, IPv4: cfg.IPv4, IPv6: cfg.IPv6, Upstream: cfg.UpstreamDNS, Recorder: events, Resolver: realAddresses, AllowedClients: cfg.AllowedClients, Log: log}).Serve(ctx, sock.dnsUDP, sock.dnsTCP)
		},
		func() error {
			return webui.New(webui.Config{
				Version:        version,
				StartedAt:      startedAt,
				IP:             cfg.IPv4,
				Root:           ca.Root(),
				CheckHost:      checkHost,
				Names:          cfg.WebHosts,
				Proxies:        cfg.WebProxies,
				AllowedClients: cfg.AllowedClients,
				Rules:          book,
				AdminPassword:  cfg.AdminPassword,
				Activity:       events,
				Metrics:        counts,
				Clients:        devices,
				Subscriptions:  subscriptions,
				Log:            log,
			}).Serve(ctx, sock.web)
		},
		func() error {
			hangups := make(chan os.Signal, 1)
			signal.Notify(hangups, syscall.SIGHUP)
			defer signal.Stop(hangups)

			for {
				select {
				case <-hangups:
					reload(book, log)
				case <-ctx.Done():
					return nil
				}
			}
		},
		func() error {
			subscriptions.Run(ctx)

			return nil
		},
		func() error {
			devices.Run(ctx)

			return nil
		},
		func() error {
			counts.Run(ctx)

			return nil
		},
	}

	errs := make(chan error, len(services))
	for _, run := range services {
		go func() { errs <- run() }()
	}

	// The first service to stop takes the others down with it.
	err = <-errs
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
