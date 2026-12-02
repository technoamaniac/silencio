package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/capture"
	"github.com/technoamaniac/silencio/internal/certauthority"
	"github.com/technoamaniac/silencio/internal/clients"
	"github.com/technoamaniac/silencio/internal/config"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/dnsserver"
	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/engine"
	"github.com/technoamaniac/silencio/internal/metrics"
	"github.com/technoamaniac/silencio/internal/pinning"
	"github.com/technoamaniac/silencio/internal/proxy"
	"github.com/technoamaniac/silencio/internal/resolver"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/webui"
)

// checkHost is a name under the private-use .internal domain that only silencio's DNS answers, so the setup page can test a device without touching any real or ad-like host.
const checkHost = "check.silencio.internal"

// serve builds every component from cfg and runs the listeners until ctx is cancelled or one of them fails.
func serve(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	files, err := filepath.Glob(filepath.Join(cfg.RulesetDir, "*.txt"))
	if err != nil || len(files) == 0 {
		return fmt.Errorf("no rulesets (*.txt) in %s", cfg.RulesetDir)
	}

	startedAt := time.Now()
	loader := ruleset.NewLoader(builtinTransforms())
	var rulesets []*ruleset.Ruleset
	var rules []rule.Rule
	var hosts []string
	for _, file := range files {
		rs, err := loader.LoadFile(file)
		if err != nil {
			return err
		}

		rulesets = append(rulesets, rs)

		for _, skipped := range rs.Skipped {
			log.Warn("skipped unsupported ruleset line", "ruleset", rs.Name, "line", skipped.Line, "reason", skipped.Reason)
		}

		rules = append(rules, rs.Rules...)
		hosts = append(hosts, rs.Domains.List()...)
	}

	intercepted := domains.NewSet(hosts)
	zones := intercepted.List()

	ca, err := certauthority.LoadOrCreate(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("loading root certificate: %w", err)
	}

	conn, err := db.Open(ctx, filepath.Join(cfg.DataDir, "silencio.db"))
	if err != nil {
		return err
	}

	defer conn.Close()

	learner, err := pinning.New(ctx, pinning.Config{DB: conn, LegacyFile: filepath.Join(cfg.DataDir, "pinned.json"), Log: log})
	if err != nil {
		return fmt.Errorf("loading learned hosts: %w", err)
	}

	devices, err := clients.New(ctx, clients.Config{DB: conn})
	if err != nil {
		return fmt.Errorf("loading device names: %w", err)
	}

	counts := metrics.New(metrics.Config{DB: conn, Log: log})
	events := activity.New(devices, devices, counts)

	neverDial := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("0.0.0.0/32"), netip.MustParsePrefix("::/128"),
		netip.PrefixFrom(cfg.IPv4, cfg.IPv4.BitLen()),
	}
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

		looped := slices.ContainsFunc(addrs, func(addr netip.Addr) bool {
			return slices.ContainsFunc(neverDial, func(p netip.Prefix) bool { return p.Contains(addr) })
		})
		var notFound *net.DNSError
		switch {
		case errors.As(err, &notFound) && notFound.IsNotFound:
		case err != nil:
			log.Warn("upstream DNS isn't answering; set SILENCIO_UPSTREAM_DNS to your network's DNS server", "upstream", cfg.UpstreamDNS, "err", err)
		case looped:
			log.Warn("upstream DNS answers an intercepted host with silencio's own address or a sinkhole; stop forwarding these hosts to silencio on your network resolver",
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

	var listeners []io.Closer
	closeListeners := func() {
		for _, l := range listeners {
			l.Close()
		}
	}

	proxyListener, err := net.Listen("tcp", cfg.ProxyAddr)
	if err != nil {
		return err
	}

	listeners = append(listeners, proxyListener)
	dnsPacketConn, err := net.ListenPacket("udp", cfg.DNSAddr)
	if err != nil {
		closeListeners()

		return err
	}

	listeners = append(listeners, dnsPacketConn)
	dnsListener, err := net.Listen("tcp", cfg.DNSAddr)
	if err != nil {
		closeListeners()

		return err
	}

	listeners = append(listeners, dnsListener)
	webCert, err := webui.LoadCertificate(cfg.DataDir, cfg.IPv4, cfg.WebHosts, cfg.WebCert, cfg.WebKey)
	if err != nil {
		closeListeners()

		return err
	}

	webListener, err := net.Listen("tcp", cfg.WebAddr)
	if err != nil {
		closeListeners()

		return err
	}

	webListener = tls.NewListener(webListener, &tls.Config{Certificates: []tls.Certificate{webCert}, MinVersion: tls.VersionTLS12})

	log.Info("silencio started",
		"version", version, "env_file", cfg.EnvFile, "https", proxyListener.Addr(), "dns", dnsPacketConn.LocalAddr(), "web", webListener.Addr(), "answer", cfg.IPv4, "upstream", cfg.UpstreamDNS,
		"rulesets", len(files), "rules", len(rules), "hosts", zones, "admin", cfg.AdminPassword != "")

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	filter := engine.New(rules, log)
	services := []func() error{
		func() error {
			return proxy.New(proxy.Config{
				CheckHost:    checkHost,
				Engine:       filter,
				Certificates: ca,
				Domains:      intercepted,
				Passthrough:  learner,
				Recorder:     events,
				Capturer:     capturer,
				Dialer:       realAddresses,
				Log:          log,
			}).Serve(ctx, proxyListener)
		},
		func() error {
			return dnsserver.New(dnsserver.Config{Domains: domains.NewSet(append(hosts, checkHost)), IPv4: cfg.IPv4, IPv6: cfg.IPv6, Upstream: cfg.UpstreamDNS, Recorder: events, Log: log}).Serve(ctx, dnsPacketConn, dnsListener)
		},
		func() error {
			return webui.New(webui.Config{
				Version:       version,
				StartedAt:     startedAt,
				IP:            cfg.IPv4,
				Root:          ca.Root(),
				Hosts:         zones,
				CheckHost:     checkHost,
				Names:         cfg.WebHosts,
				Proxies:       cfg.WebProxies,
				Rulesets:      rulesets,
				AdminPassword: cfg.AdminPassword,
				Activity:      events,
				Metrics:       counts,
				Clients:       devices,
				Pinned:        learner,
				Log:           log,
			}).Serve(ctx, webListener)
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
