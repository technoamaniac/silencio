// Package resolver finds real server addresses through the upstream DNS servers, caching them for a minute.
package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/technoamaniac/silencio/internal/iprange"
)

const (
	cacheTTL          = time.Minute
	maxCacheHosts     = 10_000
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
	cfg    Config
	lookup *net.Resolver
	dialer *net.Dialer
	now    func() time.Time

	mu    sync.Mutex
	cache map[string]cachedAddrs
}

type cachedAddrs struct {
	addrs   []netip.Addr
	expires time.Time
}

// New returns a Resolver that asks cfg.Servers.
func New(cfg Config) (*Resolver, error) {
	if len(cfg.Servers) == 0 {
		return nil, errors.New("at least one upstream DNS server is required")
	}

	r := &Resolver{cfg: cfg, dialer: &net.Dialer{Timeout: dialTimeout}, now: time.Now, cache: map[string]cachedAddrs{}}
	r.lookup = &net.Resolver{
		PreferGo: true,
		// TCP lets a refused or unreachable server fail at dial time, so the next one is tried; Go frames queries for streams on any non-packet connection.
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var errs []error
			for _, server := range cfg.Servers {
				conn, err := r.dialer.DialContext(ctx, "tcp", server.String())
				if err == nil {
					return conn, nil
				}

				errs = append(errs, err)
			}

			return nil, fmt.Errorf("no upstream DNS server reachable: %w", errors.Join(errs...))
		},
	}

	return r, nil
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
		if r.cfg.NeverDial.Contains(addr) {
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
		return cached.addrs, nil
	}

	// The trailing dot makes the name absolute, so the system's search domains are never appended.
	addrs, err := r.lookup.LookupNetIP(ctx, "ip", host+".")
	if err != nil {
		return nil, fmt.Errorf("looking up %s: %w", host, err)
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

	r.mu.Lock()
	if len(r.cache) >= maxCacheHosts {
		clear(r.cache)
	}

	r.cache[host] = cachedAddrs{addrs: addrs, expires: r.now().Add(cacheTTL)}
	r.mu.Unlock()

	return addrs, nil
}
