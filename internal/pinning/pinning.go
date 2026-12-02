// Package pinning learns which clients reject silencio's certificate for which hosts, so the proxy passes those connections through.
package pinning

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"
)

const (
	// trustedHostsNeeded is how many other hosts a client must accept silencio's certificate for before its failures count, since until then it may just not trust the root yet.
	trustedHostsNeeded = 3
	// failuresNeeded is how many failed handshakes for one host mark it as pinned for that client.
	failuresNeeded = 2
)

// saveTimeout bounds a database write made from a connection handler, which has no context of its own.
const saveTimeout = 5 * time.Second

// Config says where learned hosts are saved; LegacyFile, if it exists, is a JSON file from an earlier version that is imported once.
type Config struct {
	DB         *sql.DB
	LegacyFile string
	Log        *slog.Logger
}

// Learner decides which connections to pass through; it is safe for concurrent use.
type Learner struct {
	cfg Config

	mu      sync.Mutex
	clients map[netip.Addr]*clientState
}

type clientState struct {
	trusted  map[string]bool // Hosts this client completed an intercepted handshake with.
	failures map[string]int
	pinned   map[string]bool
}

// legacyFile is the JSON layout earlier versions saved learned hosts in.
type legacyFile struct {
	Clients map[string][]string `json:"clients"`
}

// New returns a Learner with the hosts saved in cfg.DB.
func New(ctx context.Context, cfg Config) (*Learner, error) {
	l := &Learner{cfg: cfg, clients: map[netip.Addr]*clientState{}}
	if err := l.importLegacy(ctx); err != nil {
		return nil, err
	}

	rows, err := cfg.DB.QueryContext(ctx, "SELECT client, host FROM pinned_hosts")
	if err != nil {
		return nil, fmt.Errorf("reading learned hosts: %w", err)
	}

	defer rows.Close()

	for rows.Next() {
		var client, host string
		if err := rows.Scan(&client, &host); err != nil {
			return nil, err
		}

		addr, err := netip.ParseAddr(client)
		if err != nil {
			return nil, fmt.Errorf("learned host for %q: %w", client, err)
		}

		l.state(addr).pinned[host] = true
	}

	return l, rows.Err()
}

// importLegacy copies hosts from the old JSON file into the database and renames the file so it isn't imported again.
func (l *Learner) importLegacy(ctx context.Context) error {
	if l.cfg.LegacyFile == "" {
		return nil
	}

	data, err := os.ReadFile(l.cfg.LegacyFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	if err != nil {
		return err
	}

	var saved legacyFile
	if err := json.Unmarshal(data, &saved); err != nil {
		return fmt.Errorf("%s: %w", l.cfg.LegacyFile, err)
	}

	for client, hosts := range saved.Clients {
		addr, err := netip.ParseAddr(client)
		if err != nil {
			return fmt.Errorf("%s: %w", l.cfg.LegacyFile, err)
		}

		for _, host := range hosts {
			if _, err := l.cfg.DB.ExecContext(ctx, "INSERT OR IGNORE INTO pinned_hosts (client, host) VALUES (?, ?)", addr.Unmap().String(), host); err != nil {
				return err
			}
		}
	}

	l.cfg.Log.Info("imported learned hosts into the database", "file", l.cfg.LegacyFile)

	return os.Rename(l.cfg.LegacyFile, l.cfg.LegacyFile+".imported")
}

// ShouldPassThrough reports whether client is known to reject silencio's certificate for host.
func (l *Learner) ShouldPassThrough(client netip.Addr, host string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	state, ok := l.clients[client.Unmap()]

	return ok && state.pinned[host]
}

// HandshakeSucceeded records that client accepted silencio's certificate for host.
func (l *Learner) HandshakeSucceeded(client netip.Addr, host string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	state := l.state(client.Unmap())
	state.trusted[host] = true
	delete(state.failures, host)
}

// HandshakeFailed records that client rejected silencio's certificate for host and learns host once the evidence is clear.
func (l *Learner) HandshakeFailed(client netip.Addr, host string) {
	client = client.Unmap()
	l.mu.Lock()
	defer l.mu.Unlock()

	state := l.state(client)
	if state.trusted[host] || state.pinned[host] {
		return
	}

	state.failures[host]++
	if len(state.trusted) < trustedHostsNeeded || state.failures[host] < failuresNeeded {
		return
	}

	state.pinned[host] = true
	delete(state.failures, host)
	l.cfg.Log.Info("learned pinned host, passing it through from now on", "client", client, "host", host)

	ctx, cancel := context.WithTimeout(context.Background(), saveTimeout)
	defer cancel()

	if _, err := l.cfg.DB.ExecContext(ctx, "INSERT OR IGNORE INTO pinned_hosts (client, host) VALUES (?, ?)", client.String(), host); err != nil {
		l.cfg.Log.Warn("could not save learned host", "client", client, "host", host, "err", err)
	}
}

// Forget makes silencio intercept host for client again, after an app update dropped pinning for example.
func (l *Learner) Forget(client netip.Addr, host string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	client = client.Unmap()
	state, ok := l.clients[client]
	if !ok || !state.pinned[host] {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), saveTimeout)
	defer cancel()

	if _, err := l.cfg.DB.ExecContext(ctx, "DELETE FROM pinned_hosts WHERE client = ? AND host = ?", client.String(), host); err != nil {
		return fmt.Errorf("forgetting %s for %s: %w", host, client, err)
	}

	delete(state.pinned, host)

	return nil
}

// Pinned returns each client's learned hosts, sorted, e.g. for the status page.
func (l *Learner) Pinned() map[netip.Addr][]string {
	l.mu.Lock()
	defer l.mu.Unlock()

	pinned := map[netip.Addr][]string{}
	for client, state := range l.clients {
		if len(state.pinned) > 0 {
			pinned[client] = slices.Sorted(maps.Keys(state.pinned))
		}
	}

	return pinned
}

// state returns client's state, creating it; callers hold l.mu.
func (l *Learner) state(client netip.Addr) *clientState {
	state, ok := l.clients[client]
	if !ok {
		state = &clientState{trusted: map[string]bool{}, failures: map[string]int{}, pinned: map[string]bool{}}
		l.clients[client] = state
	}

	return state
}
