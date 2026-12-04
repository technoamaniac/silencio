// Package limiter limits how fast each client address may make requests, with a token bucket per client as in CoreDNS's ratelimit plugin.
package limiter

import (
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	// maxClients is how many clients are tracked before idle ones are forgotten, so a flood from many addresses can't use up memory.
	maxClients = 10000

	// idleAfter is how long a client may be quiet before it is forgotten when the table is full.
	idleAfter = time.Minute

	// ipv6Bits is how much of an IPv6 address names a client, as one network (a /64) is usually one household or device.
	ipv6Bits = 64
)

// Config says how fast each client may go; Now defaults to time.Now.
type Config struct {
	Rate  float64 // Requests a second; a limiter made with none or less allows everything.
	Burst int     // Requests allowed at once, before the rate matters.
	Now   func() time.Time
}

// Limiter allows each client a rate of requests with bursts of up to a limit; it is safe for concurrent use.
type Limiter struct {
	rate  rate.Limit
	burst int
	now   func() time.Time

	mu      sync.Mutex // Guards clients.
	clients map[netip.Addr]*client
}

type client struct {
	bucket *rate.Limiter
	seen   time.Time
}

// New returns a Limiter for cfg, which allows everything when cfg.Rate is not positive.
func New(cfg *Config) *Limiter {
	l := &Limiter{rate: rate.Limit(cfg.Rate), burst: max(cfg.Burst, 1), now: cfg.Now, clients: make(map[netip.Addr]*client)}
	if l.now == nil {
		l.now = time.Now
	}

	return l
}

// Allow reports whether the client at addr may make a request now, and counts it if so.
func (l *Limiter) Allow(addr netip.Addr) bool {
	if l.rate <= 0 {
		return true
	}

	key := keyFor(addr)
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	c, known := l.clients[key]
	if !known {
		if len(l.clients) >= maxClients {
			l.forgetIdle(now)
		}

		c = &client{bucket: rate.NewLimiter(l.rate, l.burst)}
		l.clients[key] = c
	}

	c.seen = now

	return c.bucket.AllowN(now, 1)
}

// Forget gives the client at addr a full allowance again, such as after it proves who it is.
func (l *Limiter) Forget(addr netip.Addr) {
	l.mu.Lock()
	delete(l.clients, keyFor(addr))
	l.mu.Unlock()
}

// forgetIdle drops every client that has been quiet for idleAfter; it must be called with mu held.
func (l *Limiter) forgetIdle(now time.Time) {
	for key, c := range l.clients {
		if now.Sub(c.seen) > idleAfter {
			delete(l.clients, key)
		}
	}
}

// keyFor is the address that names addr's client: an IPv4 address as it is, an IPv6 one as its /64.
func keyFor(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, ipv6Bits).Masked().Addr()
	}

	return addr
}
