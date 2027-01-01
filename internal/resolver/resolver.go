// Package resolver finds real server addresses through the upstream DNS servers, caching them for a minute.
package resolver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/technoamaniac/silencio/internal/iprange"
	"github.com/technoamaniac/silencio/internal/limits"
)

const (
	cacheTTL          = time.Minute
	dialTimeout       = 5 * time.Second
	dialFallbackDelay = 300 * time.Millisecond // As net.Dialer waits before racing the other address family.
)

// Config lists the upstream DNS servers to ask.
type Config struct {
	Servers []netip.AddrPort
	// NeverDial holds silencio's own, local and sinkhole addresses, so neither a looping upstream nor a client can make it connect to them.
	NeverDial iprange.Set
}

// Resolver looks up and dials hosts through the upstream DNS servers; it is safe for concurrent use.
type Resolver struct {
	cfg    *Config
	lookup *net.Resolver
	dialer *net.Dialer
	now    func() time.Time

	mu    sync.Mutex
	cache map[string]cachedAddrs
}

type cachedAddrs struct {
	addrs   []netip.Addr
	err     error // A no-such-host answer, kept like addresses (RFC 2308) so a host the upstream blocks isn't asked about on every connection.
	expires time.Time
}

// NeverDial returns the addresses silencio must not connect to: local and private ranges, unspecified, multicast and reserved addresses (RFC 6890) and its own, which may include invalid ones to skip.
func NeverDial(own ...netip.Addr) iprange.Set {
	set := iprange.Local()
	for _, prefix := range []string{"0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4", "::/128", "ff00::/8"} {
		set = append(set, netip.MustParsePrefix(prefix))
	}

	for _, addr := range own {
		if addr.IsValid() {
			set = append(set, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}

	return set
}

// New returns a Resolver that asks cfg.Servers.
func New(cfg *Config) (*Resolver, error) {
	if len(cfg.Servers) == 0 {
		return nil, errors.New("at least one upstream DNS server is required")
	}

	dialer := &net.Dialer{Timeout: dialTimeout}
	lookup := &net.Resolver{
		PreferGo: true,
		// TCP lets a refused or unreachable server fail at dial time, so the next one is tried; Go frames queries for streams on any non-packet connection.
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var errs []error
			for _, server := range cfg.Servers {
				conn, err := dialer.DialContext(ctx, "tcp", server.String())
				if err == nil {
					return conn, nil
				}

				errs = append(errs, err)
			}

			return nil, fmt.Errorf("no upstream DNS server reachable: %w", errors.Join(errs...))
		},
	}

	return &Resolver{cfg: cfg, lookup: lookup, dialer: dialer, now: time.Now, cache: map[string]cachedAddrs{}}, nil
}

// Check looks up host, an intercepted one, and warns if the upstream isn't answering or sends the host back to silencio.
func (r *Resolver) Check(ctx context.Context, host string, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	addrs, err := r.LookupHost(ctx, host)
	switch {
	case isNotFound(err):
	case err != nil:
		log.Warn("upstream DNS isn't answering; set SILENCIO_UPSTREAM_DNS to your network's DNS server", "upstream", r.cfg.Servers, "err", err)
	// 0.0.0.0 and :: are how blockers answer, which devices are given as they are; any other address silencio never dials means a misconfiguration.
	case slices.ContainsFunc(addrs, func(addr netip.Addr) bool { return !addr.IsUnspecified() && r.cfg.NeverDial.HasAddr(addr) }):
		log.Warn("upstream DNS answers an intercepted host with silencio's own address or a local one; stop forwarding these hosts to silencio on your network resolver",
			"upstream", r.cfg.Servers, "host", host, "answer", addrs)
	}
}

// DialContext resolves address's host and connects to its addresses in turn, IPv4 first.
func (r *Resolver) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}

	addrs, err := r.LookupHost(ctx, host)
	if err != nil {
		return nil, err
	}

	var errs []error
	var candidates []netip.Addr
	for _, addr := range addrs {
		if r.cfg.NeverDial.HasAddr(addr) {
			errs = append(errs, fmt.Errorf("%s resolved to %s, which is silencio itself, a local address or a sinkhole: the upstream DNS must return public addresses, so don't forward this host to silencio", host, addr))

			continue
		}

		candidates = append(candidates, addr)
	}

	type dialed struct {
		conn net.Conn
		err  error
	}

	results := make(chan dialed, len(candidates))
	var attempts sync.WaitGroup
	// Connections that lose the race are closed once every attempt has finished.
	defer func() {
		attempts.Wait()
		close(results)
		for d := range results {
			if d.conn != nil {
				d.conn.Close()
			}
		}
	}()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Each address gets a head start before the next is tried too, as Happy Eyeballs (RFC 8305) and net.Dialer do, so one unreachable address doesn't cost the whole dial timeout.
	fallback := time.NewTimer(dialFallbackDelay)
	defer fallback.Stop()

	next, pending := 0, 0
	dial := func() {
		addr := candidates[next]
		next++
		pending++
		fallback.Reset(dialFallbackDelay)
		attempts.Go(func() {
			conn, err := r.dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), port))
			results <- dialed{conn: conn, err: err}
		})
	}

	if len(candidates) > 0 {
		dial()
	}

	for pending > 0 {
		select {
		case d := <-results:
			pending--
			if d.err == nil {
				return d.conn, nil
			}

			errs = append(errs, d.err)
			if next < len(candidates) {
				dial()
			}
		case <-fallback.C:
			if next < len(candidates) {
				dial()
			}
		}
	}

	return nil, fmt.Errorf("dialing %s: %w", address, errors.Join(errs...))
}

// LookupHost returns host's addresses with IPv4 first, caching them for a minute.
func (r *Resolver) LookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}

	host = strings.TrimSuffix(strings.ToLower(host), ".")
	r.mu.Lock()
	cached, ok := r.cache[host]
	r.mu.Unlock()

	if ok && r.now().Before(cached.expires) {
		return cached.addrs, cached.err
	}

	// The trailing dot makes the name absolute, so the system's search domains are never appended.
	addrs, err := r.lookup.LookupNetIP(ctx, "ip", host+".")
	if err != nil {
		err = fmt.Errorf("looking up %s: %w", host, err)
		if isNotFound(err) {
			r.remember(host, cachedAddrs{err: err})
		}

		return nil, err
	}

	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}

	slices.SortStableFunc(addrs, func(a, b netip.Addr) int {
		switch {
		case a.Is4() == b.Is4():
			return 0
		case a.Is4():
			return -1
		default:
			return 1
		}
	})

	r.remember(host, cachedAddrs{addrs: addrs})

	return addrs, nil
}

// LookupSinkhole looks host up as LookupHost does and reports whether the upstream blocks it, answering no such host or only addresses silencio never dials, which it returns.
func (r *Resolver) LookupSinkhole(ctx context.Context, host string) ([]netip.Addr, bool) {
	addrs, err := r.LookupHost(ctx, host)
	if err != nil {
		return nil, isNotFound(err)
	}

	if slices.ContainsFunc(addrs, func(addr netip.Addr) bool { return !r.cfg.NeverDial.HasAddr(addr) }) {
		return nil, false
	}

	return addrs, true
}

// remember caches entry as host's answer for cacheTTL, emptying the cache first when it is full.
func (r *Resolver) remember(host string, entry cachedAddrs) {
	entry.expires = r.now().Add(cacheTTL)
	r.mu.Lock()
	if len(r.cache) >= limits.ResolvedHosts {
		clear(r.cache)
	}

	r.cache[host] = entry
	r.mu.Unlock()
}

// isNotFound reports whether err says the host has no addresses, rather than that the upstream couldn't be asked.
func isNotFound(err error) bool {
	dnsErr, ok := errors.AsType[*net.DNSError](err)

	return ok && dnsErr.IsNotFound
}
