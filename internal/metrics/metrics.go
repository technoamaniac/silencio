// Package metrics counts what silencio did, by hour, and keeps 30 days of it in the database so the totals survive a restart.
package metrics

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
)

const (
	retention     = 30 * 24 * time.Hour
	flushInterval = 10 * time.Second
	topCount      = 6
)

// Config says where the counts are kept; Location sets where days begin and defaults to the host's time zone.
type Config struct {
	DB       *sql.DB
	Location *time.Location
	Log      *slog.Logger
}

// Counts is how often each thing happened.
type Counts struct {
	Blocked    int64 `json:"blocked"`
	Aborted    int64 `json:"aborted"`
	Rewritten  int64 `json:"rewritten"`
	Allowed    int64 `json:"allowed"`
	Removed    int64 `json:"removed"`
	DNSQueries int64 `json:"dnsQueries"`
}

func (c *Counts) add(o Counts) {
	c.Blocked += o.Blocked
	c.Aborted += o.Aborted
	c.Rewritten += o.Rewritten
	c.Allowed += o.Allowed
	c.Removed += o.Removed
	c.DNSQueries += o.DNSQueries
}

// Bucket is the counts for one hour or one day, starting at Start.
type Bucket struct {
	Start time.Time `json:"start"`
	Counts
}

// TopHost is a host and how many of its requests were blocked.
type TopHost struct {
	Host  string `json:"host"`
	Count int64  `json:"count"`
}

// TopClient is a device and how many of its requests were blocked.
type TopClient struct {
	IP      string `json:"ip"`
	Name    string `json:"name,omitempty"`
	Blocked int64  `json:"blocked"`
}

// Snapshot is what a range of the metrics adds up to; Buckets run oldest first.
type Snapshot struct {
	Range      string
	Buckets    []Bucket
	Totals     Counts
	TopHosts   []TopHost
	TopClients []TopClient
}

// hour is what has been counted for one hour but not yet written.
type hour struct {
	Counts
	hosts   map[string]int64
	clients map[string]*TopClient
}

// Recorder counts events in memory and writes them to the database every few seconds; it is safe for concurrent use.
type Recorder struct {
	cfg Config

	flushing sync.Mutex // Serialises flushes, so a Snapshot's flush waits for one already writing.

	mu      sync.Mutex      // Guards pending only, and is never held while the database is written, so Record never waits on the disk.
	pending map[int64]*hour // Keyed by Unix hour.
}

// New returns a Recorder writing to cfg.DB.
func New(cfg Config) *Recorder {
	if cfg.Location == nil {
		cfg.Location = time.Local
	}

	return &Recorder{cfg: cfg, pending: map[int64]*hour{}}
}

// Record counts event.
func (r *Recorder) Record(event activity.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()

	key := event.Time.Unix() / 3600
	h := r.pending[key]
	if h == nil {
		h = &hour{hosts: map[string]int64{}, clients: map[string]*TopClient{}}
		r.pending[key] = h
	}

	if event.Kind == activity.KindDNS {
		h.DNSQueries++

		return
	}

	h.Removed += int64(event.Removed)
	switch event.Action {
	case activity.Blocked, activity.Aborted:
		if event.Action == activity.Blocked {
			h.Blocked++
		} else {
			h.Aborted++
		}

		h.hosts[event.Host]++
		ip := event.Client.IP.String()
		client := h.clients[ip]
		if client == nil {
			client = &TopClient{IP: ip}
			h.clients[ip] = client
		}

		client.Blocked++
		client.Name = event.Client.Name
	case activity.Rewritten:
		h.Rewritten++
	case activity.Allowed:
		h.Allowed++
	}
}

// Run writes the counts every few seconds, drops what is past the retention period, and writes once more when ctx ends.
func (r *Recorder) Run(ctx context.Context) {
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
		case <-ctx.Done():
			if err := r.flush(context.WithoutCancel(ctx)); err != nil {
				r.cfg.Log.Warn("could not save metrics", "err", err)
			}

			return
		}

		if err := r.flush(ctx); err != nil {
			r.cfg.Log.Warn("could not save metrics", "err", err)

			continue
		}

		if err := r.prune(ctx, time.Now()); err != nil {
			r.cfg.Log.Warn("could not drop old metrics", "err", err)
		}
	}
}

// flush writes what has been counted since the last flush; on failure the counts go back to be tried again.
func (r *Recorder) flush(ctx context.Context) error {
	r.flushing.Lock()
	defer r.flushing.Unlock()

	r.mu.Lock()
	pending := r.pending
	r.pending = map[int64]*hour{}
	r.mu.Unlock()

	if len(pending) == 0 {
		return nil
	}

	err := r.write(ctx, pending)
	if err == nil {
		return nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	for key, h := range pending {
		current := r.pending[key]
		if current == nil {
			r.pending[key] = h

			continue
		}

		current.add(h.Counts)
		for host, n := range h.hosts {
			current.hosts[host] += n
		}

		for ip, client := range h.clients {
			if c := current.clients[ip]; c != nil {
				c.Blocked += client.Blocked
			} else {
				current.clients[ip] = client
			}
		}
	}

	return err
}

// write adds pending to the database in one transaction.
func (r *Recorder) write(ctx context.Context, pending map[int64]*hour) error {
	tx, err := r.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer tx.Rollback()

	for key, h := range pending {
		_, err := tx.ExecContext(ctx, `INSERT INTO hours (hour, blocked, aborted, rewritten, allowed, removed, dns_queries) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (hour) DO UPDATE SET blocked = blocked + excluded.blocked, aborted = aborted + excluded.aborted, rewritten = rewritten + excluded.rewritten,
				allowed = allowed + excluded.allowed, removed = removed + excluded.removed, dns_queries = dns_queries + excluded.dns_queries`,
			key, h.Blocked, h.Aborted, h.Rewritten, h.Allowed, h.Removed, h.DNSQueries)
		if err != nil {
			return err
		}

		for host, blocked := range h.hosts {
			if _, err := tx.ExecContext(ctx, `INSERT INTO hour_hosts (hour, host, blocked) VALUES (?, ?, ?) ON CONFLICT (hour, host) DO UPDATE SET blocked = blocked + excluded.blocked`, key, host, blocked); err != nil {
				return err
			}
		}

		for _, client := range h.clients {
			if _, err := tx.ExecContext(ctx, `INSERT INTO hour_clients (hour, ip, name, blocked) VALUES (?, ?, ?, ?)
				ON CONFLICT (hour, ip) DO UPDATE SET blocked = blocked + excluded.blocked, name = CASE WHEN excluded.name <> '' THEN excluded.name ELSE name END`, key, client.IP, client.Name, client.Blocked); err != nil {
				return err
			}
		}
	}

	return tx.Commit()
}

func (r *Recorder) prune(ctx context.Context, now time.Time) error {
	cutoff := now.Add(-retention).Unix() / 3600
	for _, table := range []string{"hours", "hour_hosts", "hour_clients"} {
		if _, err := r.cfg.DB.ExecContext(ctx, "DELETE FROM "+table+" WHERE hour < ?", cutoff); err != nil {
			return err
		}
	}

	return nil
}

// ErrRange is returned for a range other than 24h, 7d or 30d.
var ErrRange = errors.New("range must be 24h, 7d or 30d")

// Snapshot adds up the last 24 hours in hourly buckets, or the last 7 or 30 days in daily ones, ending at now.
func (r *Recorder) Snapshot(ctx context.Context, rangeName string, now time.Time) (Snapshot, error) {
	var buckets []Bucket
	var first int64 // The first hour of the range.
	last := now.Unix() / 3600

	switch rangeName {
	case "24h":
		first = last - 23
		for h := first; h <= last; h++ {
			buckets = append(buckets, Bucket{Start: time.Unix(h*3600, 0).UTC()})
		}
	case "7d", "30d":
		days := 7
		if rangeName == "30d" {
			days = 30
		}

		local := now.In(r.cfg.Location)
		today := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, r.cfg.Location)
		for i := days - 1; i >= 0; i-- {
			buckets = append(buckets, Bucket{Start: today.AddDate(0, 0, -i).UTC()})
		}

		first = buckets[0].Start.Unix() / 3600
	default:
		return Snapshot{}, ErrRange
	}

	if err := r.flush(ctx); err != nil {
		return Snapshot{}, fmt.Errorf("saving counts before reading them: %w", err)
	}

	snap := Snapshot{Range: rangeName, Buckets: buckets}
	rows, err := r.cfg.DB.QueryContext(ctx, `SELECT hour, blocked, aborted, rewritten, allowed, removed, dns_queries FROM hours WHERE hour BETWEEN ? AND ? ORDER BY hour`, first, last)
	if err != nil {
		return Snapshot{}, err
	}

	defer rows.Close()

	for rows.Next() {
		var key int64
		var c Counts
		if err := rows.Scan(&key, &c.Blocked, &c.Aborted, &c.Rewritten, &c.Allowed, &c.Removed, &c.DNSQueries); err != nil {
			return Snapshot{}, err
		}

		// The bucket an hour belongs to is the last one that starts at or before it.
		at := time.Unix(key*3600, 0)
		i, _ := slices.BinarySearchFunc(snap.Buckets, at, func(b Bucket, t time.Time) int { return cmp.Compare(b.Start.Unix(), t.Unix()) })
		if i == len(snap.Buckets) || !snap.Buckets[i].Start.Equal(at) {
			i--
		}

		if i >= 0 {
			snap.Buckets[i].add(c)
		}
	}

	if err := rows.Err(); err != nil {
		return Snapshot{}, err
	}

	for _, bucket := range snap.Buckets {
		snap.Totals.add(bucket.Counts)
	}

	hosts, err := r.cfg.DB.QueryContext(ctx, `SELECT host, SUM(blocked) AS total FROM hour_hosts WHERE hour BETWEEN ? AND ? GROUP BY host ORDER BY total DESC, host LIMIT ?`, first, last, topCount)
	if err != nil {
		return Snapshot{}, err
	}

	defer hosts.Close()

	for hosts.Next() {
		var top TopHost
		if err := hosts.Scan(&top.Host, &top.Count); err != nil {
			return Snapshot{}, err
		}

		snap.TopHosts = append(snap.TopHosts, top)
	}

	if err := hosts.Err(); err != nil {
		return Snapshot{}, err
	}

	// The bare name column takes its value from the row holding MAX(hour), so a device shows the name it had most recently.
	clients, err := r.cfg.DB.QueryContext(ctx, `SELECT ip, SUM(blocked) AS total, name, MAX(hour) FROM hour_clients WHERE hour BETWEEN ? AND ? GROUP BY ip ORDER BY total DESC, ip LIMIT ?`, first, last, topCount)
	if err != nil {
		return Snapshot{}, err
	}

	defer clients.Close()

	for clients.Next() {
		var top TopClient
		var newest int64
		if err := clients.Scan(&top.IP, &top.Blocked, &top.Name, &newest); err != nil {
			return Snapshot{}, err
		}

		snap.TopClients = append(snap.TopClients, top)
	}

	return snap, clients.Err()
}
