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
)

const (
	cacheTTL      = time.Minute
	maxCacheHosts = 10_000
	dialTimeout   = 5 * time.Second
)

// Config lists the upstream DNS servers to ask.
type Config struct {
	Servers []netip.AddrPort
	// NeverDial holds silencio's own addresses and the sinkhole answers blocklists give, so an upstream that hands silencio its own address can't make it connect to itself.
	NeverDial []netip.Prefix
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
	for _, addr := range addrs {
		if slices.ContainsFunc(r.cfg.NeverDial, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			errs = append(errs, fmt.Errorf("%s resolved to %s, which is silencio itself or a sinkhole: the upstream DNS must return real addresses, so don't forward this host to silencio", host, addr))

			continue
		}

		conn, err := r.dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), port))
		if err == nil {
			return conn, nil
		}

		errs = append(errs, err)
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
