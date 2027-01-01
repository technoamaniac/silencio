package limiter

import (
	"hash/maphash"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
)

// connStripes is how many locks the clients are split over, so connections from different clients rarely wait on each other.
const connStripes = 64

// Conns caps the connections held open at once, in all as they are accepted and from each client once it is known, as nginx's limit_conn caps each address below worker_connections, and keeps a value for each client holding one; it is safe for concurrent use.
type Conns[T any] struct {
	max       int64
	perClient int
	newValue  func() T // Makes a client's value when it claims its first connection; nil leaves it T's zero value.
	open      atomic.Int64
	seed      maphash.Seed
	stripes   [connStripes]connStripe[T]
}

type connStripe[T any] struct {
	mu      sync.Mutex
	clients map[netip.Addr]*connClient[T] // By address, as devices are counted, since a home network gives all its devices one IPv6 /64; forgotten once the client holds no connection.
}

type connClient[T any] struct {
	conns int
	value T
}

// Held is a connection Conns counts, which gives its place back when first closed, as netutil.LimitListener releases a connection's slot.
type Held[T any] struct {
	net.Conn
	conns   *Conns[T]
	client  netip.Addr
	claimed bool // Set by Claim, before the connection is shared.
	closed  atomic.Bool
}

// NewConns returns Conns that hold at most max connections in all and perClient for one client, making each client's value with newValue, which may be nil.
func NewConns[T any](max, perClient int, newValue func() T) *Conns[T] {
	c := &Conns[T]{max: int64(max), perClient: perClient, newValue: newValue, seed: maphash.MakeSeed()}
	for i := range c.stripes {
		c.stripes[i].clients = map[netip.Addr]*connClient[T]{}
	}

	return c
}

// Hold counts conn toward the most held in all and returns it wrapped, or reports false, leaving conn to the caller, if that many are held already.
func (c *Conns[T]) Hold(conn net.Conn) (*Held[T], bool) {
	if c.open.Add(1) > c.max {
		c.open.Add(-1)

		return nil, false
	}

	return &Held[T]{Conn: conn, conns: c}, true
}

// Value returns the value kept for client, or false if it holds no connection.
func (c *Conns[T]) Value(client netip.Addr) (T, bool) {
	key, stripe := c.stripeOf(client)
	stripe.mu.Lock()
	defer stripe.mu.Unlock()

	if held, ok := stripe.clients[key]; ok {
		return held.value, true
	}

	var zero T

	return zero, false
}

// Claim counts the connection as client's, or reports false if client holds the most already; call it at most once, before the connection is shared.
func (h *Held[T]) Claim(client netip.Addr) bool {
	key, stripe := h.conns.stripeOf(client)
	stripe.mu.Lock()
	defer stripe.mu.Unlock()

	held, ok := stripe.clients[key]
	if !ok {
		held = &connClient[T]{}
		if h.conns.newValue != nil {
			held.value = h.conns.newValue()
		}

		stripe.clients[key] = held
	}

	if held.conns >= h.conns.perClient {
		return false
	}

	held.conns++
	h.client, h.claimed = key, true

	return true
}

func (h *Held[T]) Close() error {
	if h.closed.CompareAndSwap(false, true) {
		h.conns.release(h)
	}

	return h.Conn.Close()
}

// release gives back held's place in all and, if it was claimed, its client's.
func (c *Conns[T]) release(held *Held[T]) {
	c.open.Add(-1)
	if !held.claimed {
		return
	}

	key, stripe := c.stripeOf(held.client)
	stripe.mu.Lock()
	defer stripe.mu.Unlock()

	if client, ok := stripe.clients[key]; ok {
		client.conns--
		if client.conns <= 0 {
			delete(stripe.clients, key)
		}
	}
}

// stripeOf returns the key that names client and the stripe that holds it.
func (c *Conns[T]) stripeOf(client netip.Addr) (netip.Addr, *connStripe[T]) {
	key := client.Unmap()

	return key, &c.stripes[maphash.Comparable(c.seed, key)%connStripes]
}
