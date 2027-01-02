// Package limiter limits each client address: how fast it may make requests, with a token bucket as in CoreDNS's ratelimit plugin, and how many connections it may hold at once.
package limiter

import (
	"cmp"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/technoamaniac/silencio/internal/limits"
)

// idleAfter is how long a client may be quiet before it is forgotten when the table is full.
const idleAfter = time.Minute

// Config says how fast each client may go; Now defaults to time.Now.
type Config struct {
	Rate     float64 // Requests a second; a limiter made with none or less allows everything.
	Burst    int     // Requests allowed at once, before the rate matters.
	IPv6Bits int     // How much of an IPv6 address names a client, such as 64 to count a network as one; the whole address when 0.
	Now      func() time.Time
}

// Limiter allows each client a rate of requests with bursts of up to a limit; it is safe for concurrent use.
type Limiter struct {
	rate     rate.Limit
	burst    int
	ipv6Bits int
	now      func() time.Time
	overflow *client // The allowance new clients share while the table is full of active ones.

	clients    sync.Map     // Each client's key to its *client, written once and then only read, as sync.Map suits.
	count      atomic.Int64 // How many clients are kept.
	forgetting sync.Mutex   // Held by the one caller forgetting idle clients.
}

type client struct {
	bucket *rate.Limiter
	seen   atomic.Int64 // Unix nanoseconds of the last request.
}

// New returns a Limiter for cfg, which allows everything when cfg.Rate is not positive.
func New(cfg *Config) *Limiter {
	l := &Limiter{rate: rate.Limit(cfg.Rate), burst: max(cfg.Burst, 1), ipv6Bits: cmp.Or(cfg.IPv6Bits, 128), now: cfg.Now}
	l.overflow = &client{bucket: rate.NewLimiter(l.rate, l.burst)}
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

	key := l.keyFor(addr)
	now := l.now()

	c := l.clientFor(key, now)
	c.seen.Store(now.UnixNano())

	return c.bucket.AllowN(now, 1)
}

// Forget gives the client at addr a full allowance again, such as after it proves who it is.
func (l *Limiter) Forget(addr netip.Addr) {
	if _, known := l.clients.LoadAndDelete(l.keyFor(addr)); known {
		l.count.Add(-1)
	}
}

// clientFor returns the client for key, adding a new one, and first forgetting idle ones when the table is full; if it stays full, a new client gets the overflow allowance, so a flood of new addresses can neither grow the table nor escape the limit.
func (l *Limiter) clientFor(key netip.Addr, now time.Time) *client {
	if c, known := l.clients.Load(key); known {
		return c.(*client)
	}

	if l.count.Load() >= limits.LimitedClients {
		l.forgetIdle(now)
		if l.count.Load() >= limits.LimitedClients {
			return l.overflow
		}
	}

	c, known := l.clients.LoadOrStore(key, &client{bucket: rate.NewLimiter(l.rate, l.burst)})
	if !known {
		l.count.Add(1)
	}

	return c.(*client)
}

// forgetIdle drops every client that has been quiet for idleAfter, unless another caller already is.
func (l *Limiter) forgetIdle(now time.Time) {
	if !l.forgetting.TryLock() {
		return
	}

	defer l.forgetting.Unlock()

	cutoff := now.Add(-idleAfter).UnixNano()
	l.clients.Range(func(key, value any) bool {
		// CompareAndDelete leaves a client that another caller has just replaced.
		if value.(*client).seen.Load() < cutoff && l.clients.CompareAndDelete(key, value) {
			l.count.Add(-1)
		}

		return true
	})
}

// PerSecond returns a Limiter of n requests a second to each client, with bursts of twice that, which allows everything when n is 0.
func PerSecond(n int) *Limiter {
	return New(&Config{Rate: float64(n), Burst: 2 * n})
}

// keyFor is the address that names addr's client: an IPv4 address as it is, an IPv6 one cut to ipv6Bits.
func (l *Limiter) keyFor(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, l.ipv6Bits).Masked().Addr()
	}

	return addr
}
