// Package recorder counts what silencio did by hour in memory and writes it to the database every few seconds, keeping 30 days of it.
package recorder

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/models"
)

const (
	retention     = 30 * 24 * time.Hour
	flushInterval = 10 * time.Second
)

// counts is what has been counted of each kind, for one hour or one device in an hour.
type counts struct {
	blocked, aborted, rewritten, allowed, removed, dnsQueries int64
}

func (c *counts) add(o *counts) {
	c.blocked += o.blocked
	c.aborted += o.aborted
	c.rewritten += o.rewritten
	c.allowed += o.allowed
	c.removed += o.removed
	c.dnsQueries += o.dnsQueries
}

// hour is what has been counted for one hour but not yet written.
type hour struct {
	counts
	hosts   map[string]int64
	devices map[netip.Addr]*counts
}

// device returns the counts for the device at ip, or nil if ip is not an address.
func (h *hour) device(ip netip.Addr) *counts {
	if !ip.IsValid() {
		return nil
	}

	if h.devices[ip] == nil {
		h.devices[ip] = &counts{}
	}

	return h.devices[ip]
}

// Recorder counts events in memory and writes them to the database every few seconds; it is safe for concurrent use.
type Recorder struct {
	db  *db.Client
	log *slog.Logger
	now func() time.Time

	flushing sync.Mutex // Serialises flushes, so a Flush waits for one already writing.

	mu      sync.Mutex      // Guards pending only, and is never held while the database is written, so Record never waits on the disk.
	pending map[int64]*hour // Keyed by Unix hour.
}

// New returns a Recorder writing to dbClient.
func New(dbClient *db.Client, log *slog.Logger) *Recorder {
	return &Recorder{db: dbClient, log: log, now: time.Now, pending: map[int64]*hour{}}
}

// Record counts event; it never waits on the database.
func (r *Recorder) Record(event activity.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()

	key := event.Time.Unix() / 3600
	h := r.pending[key]
	if h == nil {
		h = &hour{hosts: map[string]int64{}, devices: map[netip.Addr]*counts{}}
		r.pending[key] = h
	}

	if event.Kind == activity.KindDNS {
		h.dnsQueries++

		return
	}

	h.removed += int64(event.Removed)
	switch event.Action {
	case activity.HTTPBlocked, activity.HTTPAborted:
		if event.Action == activity.HTTPBlocked {
			h.blocked++
		} else {
			h.aborted++
		}

		h.hosts[event.Host]++
		if device := h.device(event.Client.IP); device != nil {
			device.blocked++
		}
	case activity.HTTPRewritten:
		h.rewritten++
		if device := h.device(event.Client.IP); device != nil {
			device.rewritten++
		}
	case activity.HTTPAllowed:
		h.allowed++
	}
}

// Flush writes what has been counted since the last flush; on failure the counts go back to be tried again.
func (r *Recorder) Flush(ctx context.Context) error {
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

		current.add(&h.counts)
		for host, n := range h.hosts {
			current.hosts[host] += n
		}

		for ip, device := range h.devices {
			if current.devices[ip] == nil {
				current.devices[ip] = &counts{}
			}

			current.devices[ip].add(device)
		}
	}

	return err
}

// Run writes the counts every few seconds, drops what is past the retention period, and writes once more when ctx ends.
func (r *Recorder) Run(ctx context.Context) {
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
		case <-ctx.Done():
			if err := r.Flush(context.WithoutCancel(ctx)); err != nil {
				r.log.Warn("could not save metrics", "err", err)
			}

			return
		}

		if err := r.Flush(ctx); err != nil {
			r.log.Warn("could not save metrics", "err", err)

			continue
		}

		if err := r.prune(ctx); err != nil {
			r.log.Warn("could not drop old metrics", "err", err)
		}
	}
}

func (r *Recorder) prune(ctx context.Context) error {
	return r.db.Metrics.Delete(ctx, &db.DeleteMetricsInput{Before: r.now().Add(-retention).Unix() / 3600})
}

// write adds pending to the database.
func (r *Recorder) write(ctx context.Context, pending map[int64]*hour) error {
	var metrics []*models.Metric
	for key, h := range pending {
		for name, value := range map[string]int64{
			models.MetricBlocked: h.blocked, models.MetricAborted: h.aborted, models.MetricRewritten: h.rewritten,
			models.MetricAllowed: h.allowed, models.MetricRemoved: h.removed, models.MetricDNSQueries: h.dnsQueries,
		} {
			if value != 0 {
				metrics = append(metrics, &models.Metric{Hour: key, Name: name, Value: value})
			}
		}

		for host, value := range h.hosts {
			metrics = append(metrics, &models.Metric{Hour: key, Name: models.MetricHostBlocked, Key: host, Value: value})
		}

		for ip, device := range h.devices {
			for name, value := range map[string]int64{models.MetricDeviceBlocked: device.blocked, models.MetricDeviceRewritten: device.rewritten} {
				if value != 0 {
					metrics = append(metrics, &models.Metric{Hour: key, Name: name, Key: ip.String(), Value: value})
				}
			}
		}
	}

	for _, metric := range metrics {
		if err := metric.Validate(); err != nil {
			return err
		}
	}

	return r.db.Metrics.Update(ctx, metrics)
}
