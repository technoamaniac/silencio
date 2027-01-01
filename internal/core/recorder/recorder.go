// Package recorder counts what silencio did by hour in memory and writes it to the database every few seconds, keeping 30 days of it.
package recorder

import (
	"context"
	"hash/maphash"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/models"
)

const (
	retention      = 30 * 24 * time.Hour
	flushInterval  = 10 * time.Second
	stripes        = 16   // Parts the counts are split into by device, so devices don't wait for each other.
	maxKeysPerHour = 1000 // The most hosts, devices, rules that decide and rules that rewrite an hour stores each, since clients choose them, rules by the requests they make: the first seen.
)

// counts is what has been counted of each kind, for one hour or one device in an hour.
type counts struct {
	blocked, aborted, rewritten, allowed, removed, dnsQueries, dnsDenied int64
}

func (c *counts) add(o *counts) {
	c.blocked += o.blocked
	c.aborted += o.aborted
	c.rewritten += o.rewritten
	c.allowed += o.allowed
	c.removed += o.removed
	c.dnsQueries += o.dnsQueries
	c.dnsDenied += o.dnsDenied
}

// ruleKey is a rule as events name it: its ruleset's name and its text.
type ruleKey struct {
	ruleset, text string
}

// ruleCounts is what one rule did: the requests it decided or responses it ran on, and the items it removed.
type ruleCounts struct {
	hits, removed int64
}

// hour is what has been counted for one hour but not yet written.
type hour struct {
	counts
	hosts    map[string]int64
	devices  map[netip.Addr]*counts
	rules    map[ruleKey]*ruleCounts // Rules that decided requests, which host lists name by the million.
	rewrites map[ruleKey]*ruleCounts // Rules that ran on responses, apart so blocks never crowd them out; no rule is in both.
}

// add adds what o counted to h.
func (h *hour) add(o *hour) {
	h.counts.add(&o.counts)
	for host, n := range o.hosts {
		h.hosts[host] += n
	}

	for ip, device := range o.devices {
		if h.devices[ip] == nil {
			h.devices[ip] = &counts{}
		}

		h.devices[ip].add(device)
	}

	addRules(h.rules, o.rules)
	addRules(h.rewrites, o.rewrites)
}

// device returns the counts for the device at ip, or nil if ip is not an address or the hour has no room for another device.
func (h *hour) device(ip netip.Addr) *counts {
	if !ip.IsValid() {
		return nil
	}

	device := h.devices[ip]
	if device == nil && len(h.devices) < maxKeysPerHour {
		device = &counts{}
		h.devices[ip] = device
	}

	return device
}

// countRule counts a hit for the rule that decided event, if one did.
func (h *hour) countRule(event activity.Event) {
	if event.Rule == "" {
		return
	}

	if rule := countsFor(h.rules, event.Ruleset, event.Rule); rule != nil {
		rule.hits++
	}
}

// countRewrites counts each rewrite rule run on event's response and what it removed; when one failed, only its run counts, as the others' edits were thrown away.
func (h *hour) countRewrites(event activity.Event) {
	failed := slices.ContainsFunc(event.RewriteRules, func(run activity.RewriteRule) bool { return run.Failed })
	for _, run := range event.RewriteRules {
		if failed && !run.Failed {
			continue
		}

		if rule := countsFor(h.rewrites, run.Ruleset, run.Rule); rule != nil {
			rule.hits++
			rule.removed += int64(run.Removed)
		}
	}
}

// countBlocked counts a blocked request or denied lookup for its host and device.
func (h *hour) countBlocked(event activity.Event) {
	if hasRoom(h.hosts, event.Host) {
		h.hosts[event.Host]++
	}

	if device := h.device(event.Client.IP); device != nil {
		device.blocked++
	}
}

// stripe holds the counts of some of the devices, behind its own lock.
type stripe struct {
	mu      sync.Mutex      // Never held while the database is written, so Record never waits on the disk.
	pending map[int64]*hour // Keyed by Unix hour.
	_       [128]byte       // Keeps the next stripe's lock off this one's cache line, 128 bytes at most.
}

// hour returns the counts for the Unix hour key, adding them if they are new; it must be called with s.mu held.
func (s *stripe) hour(key int64) *hour {
	h := s.pending[key]
	if h == nil {
		h = &hour{hosts: map[string]int64{}, devices: map[netip.Addr]*counts{}, rules: map[ruleKey]*ruleCounts{}, rewrites: map[ruleKey]*ruleCounts{}}
		s.pending[key] = h
	}

	return h
}

// keys are the hosts, devices and rules one hour stores.
type keys struct {
	hosts    map[string]struct{}
	devices  map[netip.Addr]struct{}
	rules    map[ruleKey]struct{}
	rewrites map[ruleKey]struct{}
}

// Recorder counts events in memory and writes them to the database every few seconds; it is safe for concurrent use.
type Recorder struct {
	db  *db.Client
	log *slog.Logger
	now func() time.Time

	flushing sync.Mutex      // Serialises flushes, so a Flush waits for one already writing.
	kept     map[int64]*keys // The hosts, devices and rules each recent hour stores, guarded by flushing.

	seed    maphash.Seed
	stripes [stripes]stripe // A device's events always go to the same stripe, chosen by its address.
}

// New returns a Recorder writing to dbClient.
func New(dbClient *db.Client, log *slog.Logger) *Recorder {
	r := &Recorder{db: dbClient, log: log, now: time.Now, kept: map[int64]*keys{}, seed: maphash.MakeSeed()}
	for i := range r.stripes {
		r.stripes[i].pending = map[int64]*hour{}
	}

	return r
}

// Record counts event; it never waits on the database.
func (r *Recorder) Record(event activity.Event) {
	s := &r.stripes[maphash.Comparable(r.seed, event.Client.IP)%stripes]
	s.mu.Lock()
	defer s.mu.Unlock()

	h := s.hour(event.Time.Unix() / 3600)
	if event.Kind == activity.KindDNS {
		h.dnsQueries++
		// A device asks for A, AAAA and often HTTPS records each time it looks a site up, so only the A lookup counts as one site blocked.
		if event.Action == activity.DNSDenied && event.QType == "A" {
			h.dnsDenied++
			h.countBlocked(event)
			h.countRule(event)
		}

		return
	}

	h.countRule(event)
	h.countRewrites(event)
	h.removed += int64(event.Removed)
	switch event.Action {
	case activity.HTTPBlocked, activity.HTTPAborted:
		if event.Action == activity.HTTPBlocked {
			h.blocked++
		} else {
			h.aborted++
		}

		h.countBlocked(event)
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

	pending := map[int64]*hour{}
	for i := range r.stripes {
		s := &r.stripes[i]
		s.mu.Lock()
		taken := s.pending
		s.pending = map[int64]*hour{}
		s.mu.Unlock()

		for key, h := range taken {
			if total := pending[key]; total != nil {
				total.add(h)
			} else {
				pending[key] = h
			}
		}
	}

	if len(pending) == 0 {
		return nil
	}

	err := r.write(ctx, pending)
	if err == nil {
		return nil
	}

	// Any stripe can hold them, as they are added together again on the next flush.
	s := &r.stripes[0]
	s.mu.Lock()
	defer s.mu.Unlock()

	for key, h := range pending {
		s.hour(key).add(h)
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

// write adds pending to the database, first dropping from it the hosts, devices and rules their hour has no room for.
func (r *Recorder) write(ctx context.Context, pending map[int64]*hour) error {
	thisHour := r.now().Unix() / 3600
	for key := range r.kept {
		if key < thisHour-1 {
			delete(r.kept, key)
		}
	}

	var metrics []*models.Metric
	for key, h := range pending {
		kept := r.kept[key]
		if kept == nil {
			kept = &keys{hosts: map[string]struct{}{}, devices: map[netip.Addr]struct{}{}, rules: map[ruleKey]struct{}{}, rewrites: map[ruleKey]struct{}{}}
			r.kept[key] = kept
		}

		for name, value := range map[string]int64{
			models.MetricBlocked: h.blocked, models.MetricAborted: h.aborted, models.MetricRewritten: h.rewritten,
			models.MetricAllowed: h.allowed, models.MetricRemoved: h.removed, models.MetricDNSQueries: h.dnsQueries,
			models.MetricDNSDenied: h.dnsDenied,
		} {
			if value != 0 {
				metrics = append(metrics, &models.Metric{Hour: key, Name: name, Value: value})
			}
		}

		for host, value := range h.hosts {
			if !keep(kept.hosts, host) {
				delete(h.hosts, host)

				continue
			}

			metrics = append(metrics, &models.Metric{Hour: key, Name: models.MetricHostBlocked, Key: host, Value: value})
		}

		for ip, device := range h.devices {
			if !keep(kept.devices, ip) {
				delete(h.devices, ip)

				continue
			}

			for name, value := range map[string]int64{models.MetricDeviceBlocked: device.blocked, models.MetricDeviceRewritten: device.rewritten} {
				if value != 0 {
					metrics = append(metrics, &models.Metric{Hour: key, Name: name, Key: ip.String(), Value: value})
				}
			}
		}

		metrics = appendRules(metrics, key, h.rules, kept.rules)
		metrics = appendRules(metrics, key, h.rewrites, kept.rewrites)
	}

	for _, metric := range metrics {
		if err := metric.Validate(); err != nil {
			return err
		}
	}

	return r.db.Metrics.Update(ctx, metrics)
}

// countsFor returns the counts in rules for the rule in ruleset with text, or nil if rules has no room for another.
func countsFor(rules map[ruleKey]*ruleCounts, ruleset, text string) *ruleCounts {
	key := ruleKey{ruleset, text}
	counted := rules[key]
	if counted == nil && len(rules) < maxKeysPerHour {
		counted = &ruleCounts{}
		rules[key] = counted
	}

	return counted
}

// addRules adds what src counted for each rule to dst.
func addRules(dst, src map[ruleKey]*ruleCounts) {
	for key, rule := range src {
		if dst[key] == nil {
			dst[key] = &ruleCounts{}
		}

		dst[key].hits += rule.hits
		dst[key].removed += rule.removed
	}
}

// appendRules appends to metrics what each rule in rules did in the Unix hour key, first dropping from rules those kept has no room for.
func appendRules(metrics []*models.Metric, key int64, rules map[ruleKey]*ruleCounts, kept map[ruleKey]struct{}) []*models.Metric {
	for rk, rule := range rules {
		if !keep(kept, rk) {
			delete(rules, rk)

			continue
		}

		for name, value := range map[string]int64{models.MetricRuleHits: rule.hits, models.MetricRuleRemoved: rule.removed} {
			if value != 0 {
				metrics = append(metrics, &models.Metric{Hour: key, Name: name, Key: models.RuleKey(rk.ruleset, rk.text), Value: value})
			}
		}
	}

	return metrics
}

// hasRoom reports whether counts has room for another key or already has key, looking it up only when full.
func hasRoom[K comparable, V any](counts map[K]V, key K) bool {
	if len(counts) < maxKeysPerHour {
		return true
	}

	_, found := counts[key]

	return found
}

// keep reports whether kept has key, adding it if there is room for another.
func keep[K comparable](kept map[K]struct{}, key K) bool {
	if !hasRoom(kept, key) {
		return false
	}

	kept[key] = struct{}{}

	return true
}
