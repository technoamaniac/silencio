package proxy

import (
	"hash/maphash"
	"net/netip"
	"sync"

	"github.com/technoamaniac/silencio/internal/engine"
)

// shareStripes is how many locks the clients are split over, so connections from different clients rarely wait on each other.
const shareStripes = 64

// shares counts the connections each client holds and gives each its own share of the rewrite budget, so no client can take all of either, as nginx's limit_conn caps each address below worker_connections; it is safe for concurrent use.
type shares struct {
	maxConns int
	budget   int64          // Bytes one client's responses being rewritten may hold.
	whole    *engine.Budget // The budget every client's share is part of.
	seed     maphash.Seed
	stripes  [shareStripes]shareStripe
}

type shareStripe struct {
	mu      sync.Mutex
	clients map[netip.Addr]*share // By address, as devices are counted, since a home network gives all its devices one IPv6 /64; forgotten once the client holds no connection.
}

// share is what one client holds.
type share struct {
	conns  int
	budget *engine.Budget
}

func newShares(maxConns int, budget int64, whole *engine.Budget) *shares {
	s := &shares{maxConns: maxConns, budget: budget, whole: whole, seed: maphash.MakeSeed()}
	for i := range s.stripes {
		s.stripes[i].clients = map[netip.Addr]*share{}
	}

	return s
}

// acquire counts a connection from client, or reports false if the client holds the most it may already.
func (s *shares) acquire(client netip.Addr) bool {
	key, stripe := s.stripeOf(client)
	stripe.mu.Lock()
	defer stripe.mu.Unlock()

	sh, known := stripe.clients[key]
	if !known {
		sh = &share{budget: engine.NewBudget(s.budget, s.whole)}
		stripe.clients[key] = sh
	}

	if sh.conns >= s.maxConns {
		return false
	}

	sh.conns++

	return true
}

// release counts a connection from client as closed, forgetting the client once it holds none.
func (s *shares) release(client netip.Addr) {
	key, stripe := s.stripeOf(client)
	stripe.mu.Lock()
	defer stripe.mu.Unlock()

	if sh, known := stripe.clients[key]; known {
		sh.conns--
		if sh.conns <= 0 {
			delete(stripe.clients, key)
		}
	}
}

// budgetOf returns client's share of the rewrite budget, or the whole budget for a client that no longer holds a connection.
func (s *shares) budgetOf(client netip.Addr) *engine.Budget {
	key, stripe := s.stripeOf(client)
	stripe.mu.Lock()
	defer stripe.mu.Unlock()

	if sh, known := stripe.clients[key]; known {
		return sh.budget
	}

	return s.whole
}

// stripeOf returns the key that names client and the stripe that holds it.
func (s *shares) stripeOf(client netip.Addr) (netip.Addr, *shareStripe) {
	key := client.Unmap()

	return key, &s.stripes[maphash.Comparable(s.seed, key)%shareStripes]
}
