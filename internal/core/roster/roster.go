// Package roster keeps the devices silencio has seen: it looks up each one's hostname live and saves when each was last seen.
package roster

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/models"
)

const (
	lookupTimeout = 3 * time.Second
	hostnameTTL   = 5 * time.Minute // How long a hostname, or the lack of one, is kept before it is looked up again.
	flushInterval = 10 * time.Second
)

// hostname is what a device's address resolved to, until expires.
type hostname struct {
	name    string
	expires time.Time
}

// Roster is the set of devices seen; it is safe for concurrent use.
type Roster struct {
	db     *db.Client
	lookup func(ctx context.Context, ip netip.Addr) string // Resolves a hostname, or returns "".
	log    *slog.Logger
	now    func() time.Time

	mu        sync.Mutex
	hostnames map[netip.Addr]hostname
	queued    map[netip.Addr]struct{}  // Addresses waiting for a lookup.
	touched   map[netip.Addr]time.Time // When each device was last seen, until it is saved.
	lookups   chan netip.Addr
}

// New returns a Roster saving through dbClient, which resolves hostnames with a reverse DNS lookup; it makes no database call until Run.
func New(dbClient *db.Client, log *slog.Logger) *Roster {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	return &Roster{db: dbClient, lookup: reverseLookup, log: log, now: time.Now, hostnames: map[netip.Addr]hostname{}, queued: map[netip.Addr]struct{}{}, touched: map[netip.Addr]time.Time{}, lookups: make(chan netip.Addr, 64)}
}

// Name returns the hostname ip last resolved to, or "" if it has none or has not been looked up yet; it never waits, and looks the address up again in the background once the hostname is old.
func (r *Roster) Name(ip netip.Addr) string {
	r.mu.Lock()
	defer r.mu.Unlock()

	known := r.hostnames[ip]
	r.refresh(ip, known)

	return known.name
}

// Record notes that event's client was seen, and looks its hostname up if that is not known or is old; it never blocks.
func (r *Roster) Record(event activity.Event) {
	ip := event.Client.IP
	if !ip.IsValid() {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if event.Time.After(r.touched[ip]) {
		r.touched[ip] = event.Time
	}

	r.refresh(ip, r.hostnames[ip])
}

// Run looks up hostnames and saves when devices were seen every few seconds, and once more when ctx ends.
func (r *Roster) Run(ctx context.Context) {
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	for {
		select {
		case ip := <-r.lookups:
			r.resolve(ctx, ip)
		case <-ticker.C:
			r.flush(ctx)
		case <-ctx.Done():
			r.flush(context.WithoutCancel(ctx))

			return
		}
	}
}

// refresh queues a lookup of ip unless known is still fresh; the caller holds r.mu.
func (r *Roster) refresh(ip netip.Addr, known hostname) {
	if r.now().Before(known.expires) {
		return
	}

	if _, waiting := r.queued[ip]; waiting {
		return
	}

	select {
	case r.lookups <- ip:
		r.queued[ip] = struct{}{}
	default: // Too many at once; the next event from it asks again.
	}
}

// resolve looks ip's hostname up and keeps it.
func (r *Roster) resolve(ctx context.Context, ip netip.Addr) {
	lookupCtx, cancel := context.WithTimeout(ctx, lookupTimeout)
	name := r.lookup(lookupCtx, ip)
	cancel()

	r.mu.Lock()
	defer r.mu.Unlock()

	r.hostnames[ip] = hostname{name: name, expires: r.now().Add(hostnameTTL)}
	delete(r.queued, ip)
}

// flush saves when each device was last seen since the last flush; on failure they are kept for the next.
func (r *Roster) flush(ctx context.Context) {
	r.mu.Lock()
	touched := r.touched
	r.touched = map[netip.Addr]time.Time{}
	r.mu.Unlock()

	if len(touched) == 0 {
		return
	}

	seen := make([]*models.Device, 0, len(touched))
	for ip, at := range touched {
		lastSeen := at.UTC()
		seen = append(seen, &models.Device{IP: ip, LastSeen: &lastSeen})
	}

	if _, err := r.db.Devices.Update(ctx, seen); err != nil {
		r.log.Warn("could not save when devices were seen", "err", err)

		r.mu.Lock()
		defer r.mu.Unlock()

		for ip, at := range touched {
			if at.After(r.touched[ip]) {
				r.touched[ip] = at
			}
		}
	}
}

// reverseLookup resolves a hostname from the network's own reverse DNS.
func reverseLookup(ctx context.Context, ip netip.Addr) string {
	names, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		return ""
	}

	return strings.TrimSuffix(names[0], ".")
}
