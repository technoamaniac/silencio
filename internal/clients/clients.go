// Package clients remembers the devices silencio has served: what they are called, when they were last seen and what was blocked for them today.
package clients

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
)

const lookupTimeout = 3 * time.Second

// Name sources, as the web UI reports them.
const (
	SourceUser       = "user"
	SourceReverseDNS = "reverse-dns"
	SourceNone       = "none"
)

// Config says where the names the admin gave are saved and how a device's name is guessed.
type Config struct {
	DB     *sql.DB
	Lookup func(ctx context.Context, ip netip.Addr) string // Guesses a name, or returns ""; defaults to a reverse DNS lookup.
}

// Client is one device.
type Client struct {
	IP         netip.Addr
	Name       string
	NameSource string
	LastSeen   time.Time
	Blocked    int64 // Today.
	Rewritten  int64 // Today.

	// NotDecrypting is set when the device looked up intercepted hosts today but none of its HTTPS reached silencio decrypted, as when it doesn't trust the certificate.
	NotDecrypting bool
}

// minLookups is how many intercepted lookups a device makes before silencio calls it a device that never gets decrypted.
const minLookups = 3

type entry struct {
	userName    string
	guessedName string
	lastSeen    time.Time
	day         string
	blocked     int64
	rewritten   int64
	intercepted int64 // DNS lookups silencio answered with its own address, today.
	requests    int64 // HTTPS requests silencio decrypted, today.
}

// Registry is the set of known devices; it is safe for concurrent use.
type Registry struct {
	cfg Config
	now func() time.Time

	mu      sync.Mutex
	entries map[netip.Addr]*entry
	guesses chan netip.Addr
}

// New returns a Registry that knows the names saved in cfg.DB.
func New(ctx context.Context, cfg Config) (*Registry, error) {
	if cfg.Lookup == nil {
		cfg.Lookup = reverseLookup
	}

	r := &Registry{cfg: cfg, now: time.Now, entries: map[netip.Addr]*entry{}, guesses: make(chan netip.Addr, 64)}
	rows, err := cfg.DB.QueryContext(ctx, "SELECT ip, name FROM device_names")
	if err != nil {
		return nil, fmt.Errorf("reading device names: %w", err)
	}

	defer rows.Close()

	for rows.Next() {
		var ip, name string
		if err := rows.Scan(&ip, &name); err != nil {
			return nil, err
		}

		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return nil, fmt.Errorf("device name for %q: %w", ip, err)
		}

		r.entries[addr] = &entry{userName: name}
	}

	return r, rows.Err()
}

// reverseLookup guesses a name from the network's own reverse DNS.
func reverseLookup(ctx context.Context, ip netip.Addr) string {
	names, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		return ""
	}

	return strings.TrimSuffix(names[0], ".")
}

// Name returns what the user called ip, else the guessed name, else "".
func (r *Registry) Name(ip netip.Addr) string {
	r.mu.Lock()
	defer r.mu.Unlock()

	if e := r.entries[ip]; e != nil {
		return displayName(e)
	}

	return ""
}

func displayName(e *entry) string {
	if e.userName != "" {
		return e.userName
	}

	return e.guessedName
}

// Record notes that event's client was seen and counts what was done for it; a client seen for the first time is queued for a name guess.
func (r *Registry) Record(event activity.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	e := r.entries[event.Client.IP]
	fresh := e == nil
	if fresh {
		e = &entry{}
		r.entries[event.Client.IP] = e
	}

	e.lastSeen = event.Time
	if today := now.Format(time.DateOnly); e.day != today {
		e.day, e.blocked, e.rewritten, e.intercepted, e.requests = today, 0, 0, 0, 0
	}

	if event.Kind == activity.KindDNS && event.Action == activity.Intercepted {
		e.intercepted++
	}

	if event.Kind == activity.KindHTTP {
		e.requests++
	}

	switch event.Action {
	case activity.Blocked, activity.Aborted:
		e.blocked++
	case activity.Rewritten:
		e.rewritten++
	}

	if fresh {
		select {
		case r.guesses <- event.Client.IP:
		default: // Too many new devices at once; this one stays unnamed until silencio restarts.
		}
	}
}

// Run guesses names for newly seen devices until ctx ends.
func (r *Registry) Run(ctx context.Context) {
	for {
		select {
		case ip := <-r.guesses:
			lookupCtx, cancel := context.WithTimeout(ctx, lookupTimeout)
			name := r.cfg.Lookup(lookupCtx, ip)
			cancel()

			r.mu.Lock()
			if e := r.entries[ip]; e != nil && name != "" {
				e.guessedName = name
			}

			r.mu.Unlock()
		case <-ctx.Done():
			return
		}
	}
}

// List returns every device seen since silencio started, most recently seen first.
func (r *Registry) List() []Client {
	r.mu.Lock()
	defer r.mu.Unlock()

	today := r.now().Format(time.DateOnly)
	var list []Client
	for ip, e := range r.entries {
		if e.lastSeen.IsZero() {
			continue // Named by the user but not seen since silencio started.
		}

		c := Client{IP: ip, Name: displayName(e), NameSource: SourceNone, LastSeen: e.lastSeen}
		switch {
		case e.userName != "":
			c.NameSource = SourceUser
		case e.guessedName != "":
			c.NameSource = SourceReverseDNS
		}

		if e.day == today {
			c.Blocked, c.Rewritten = e.blocked, e.rewritten
			c.NotDecrypting = e.intercepted >= minLookups && e.requests == 0
		}

		list = append(list, c)
	}

	slices.SortFunc(list, func(a, b Client) int {
		if c := b.LastSeen.Compare(a.LastSeen); c != 0 {
			return c
		}

		return a.IP.Compare(b.IP)
	})

	return list
}

// Rename gives ip a name of the user's choosing and saves it; an empty name goes back to the guessed one.
func (r *Registry) Rename(ctx context.Context, ip netip.Addr, name string) error {
	name = strings.TrimSpace(name)
	var err error
	if name == "" {
		_, err = r.cfg.DB.ExecContext(ctx, "DELETE FROM device_names WHERE ip = ?", ip.String())
	} else {
		_, err = r.cfg.DB.ExecContext(ctx, "INSERT INTO device_names (ip, name) VALUES (?, ?) ON CONFLICT (ip) DO UPDATE SET name = excluded.name", ip.String(), name)
	}

	if err != nil {
		return fmt.Errorf("saving name: %w", err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	e := r.entries[ip]
	if e == nil {
		e = &entry{}
		r.entries[ip] = e
	}

	e.userName = name

	return nil
}
