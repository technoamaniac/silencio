// Package metrics is the service for what silencio did: it adds up the counts the recorder keeps in the database.
package metrics

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/models"
)

// Range is how far back a Snapshot looks.
type Range string

// The ranges: the last 24 hours in hourly buckets, or the last 7 or 30 days in daily ones.
const (
	Range24h Range = "24h"
	Range7d  Range = "7d"
	Range30d Range = "30d"
)

// ErrRange is returned for a range other than Range24h, Range7d or Range30d.
var ErrRange = errors.New("range must be 24h, 7d or 30d")

// topCount is how many hosts, devices and rules each top list holds; the overview's cards scroll, so it can be more than they show at once.
const topCount = 50

// Counts is how often each thing happened.
type Counts struct {
	Blocked    int64 `json:"blocked"`
	Aborted    int64 `json:"aborted"`
	Rewritten  int64 `json:"rewritten"`
	Allowed    int64 `json:"allowed"`
	Removed    int64 `json:"removed"`
	DNSQueries int64 `json:"dnsQueries"`
	DNSDenied  int64 `json:"dnsDenied"` // Lookups of hosts a rule blocks outright, also counted in DNSQueries.
}

func (c *Counts) add(o Counts) {
	c.Blocked += o.Blocked
	c.Aborted += o.Aborted
	c.Rewritten += o.Rewritten
	c.Allowed += o.Allowed
	c.Removed += o.Removed
	c.DNSQueries += o.DNSQueries
	c.DNSDenied += o.DNSDenied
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

// TopDevice is a device and how many of its requests were blocked.
type TopDevice struct {
	IP      string `json:"ip"`
	Name    string `json:"name,omitempty"`
	Blocked int64  `json:"blocked"`
}

// TopRule is a rule and how many requests it decided or, for a rewrite rule, responses it ran on.
type TopRule struct {
	Ruleset string `json:"ruleset"`
	Rule    string `json:"rule"`
	Count   int64  `json:"count"`
}

// Snapshot is what a range of the metrics adds up to; Buckets run oldest first.
type Snapshot struct {
	Range      Range
	Buckets    []*Bucket
	Totals     Counts
	TopHosts   []*TopHost
	TopDevices []*TopDevice
	TopRules   []*TopRule
}

// DeviceActivity is what silencio did today for the device at IP.
type DeviceActivity struct {
	IP        netip.Addr
	Blocked   int64
	Rewritten int64
}

// deviceToday is what was counted for one device today.
type deviceToday struct {
	blocked, rewritten int64
}

// SnapshotInput says which Range to add up, ending now; days begin in Location, or in the host's time zone if it is nil.
type SnapshotInput struct {
	Range    Range
	Location *time.Location
}

// DeviceActivityInput says where "today" begins: in Location, or in the host's time zone if it is nil.
type DeviceActivityInput struct {
	Location *time.Location
}

// Service is what the admin may read of what silencio counted.
type Service interface {
	// GetSnapshot adds up the last 24 hours in hourly buckets, or the last 7 or 30 days in daily ones, ending at now.
	GetSnapshot(ctx context.Context, input *SnapshotInput) (*Snapshot, error)

	// GetDeviceActivity returns what was done today for each device it was done for, in address order.
	GetDeviceActivity(ctx context.Context, input *DeviceActivityInput) ([]*DeviceActivity, error)
}

// Flusher saves counts still in memory, so a read includes them.
type Flusher interface {
	Flush(ctx context.Context) error
}

type service struct {
	db       *db.Client
	flusher  Flusher
	location *time.Location // Where days begin when the caller names no zone.
	now      func() time.Time
}

// New returns the Service that reads counts from dbClient after flusher has saved them; days begin in the host's time zone.
func New(dbClient *db.Client, flusher Flusher) Service {
	return &service{db: dbClient, flusher: flusher, location: time.Local, now: time.Now}
}

func (r *service) GetSnapshot(ctx context.Context, input *SnapshotInput) (*Snapshot, error) {
	if err := auth.RequireAdmin(ctx); err != nil {
		return nil, err
	}

	now := r.now()
	var buckets []*Bucket
	var first int64 // The first hour of the range.
	last := now.Unix() / 3600

	switch input.Range {
	case Range24h:
		first = last - 23
		for h := first; h <= last; h++ {
			buckets = append(buckets, &Bucket{Start: time.Unix(h*3600, 0).UTC()})
		}
	case Range7d, Range30d:
		days := 7
		if input.Range == Range30d {
			days = 30
		}

		location := r.locationOr(input.Location)
		local := now.In(location)
		today := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, location)
		for i := days - 1; i >= 0; i-- {
			buckets = append(buckets, &Bucket{Start: today.AddDate(0, 0, -i).UTC()})
		}

		first = buckets[0].Start.Unix() / 3600
	default:
		return nil, ErrRange
	}

	if err := r.flusher.Flush(ctx); err != nil {
		return nil, fmt.Errorf("saving counts before reading them: %w", err)
	}

	snap := &Snapshot{Range: input.Range, Buckets: buckets}
	rows, err := r.db.Metrics.GetMetrics(ctx, &db.GetMetricsInput{First: first, Last: last, Names: []string{models.MetricBlocked, models.MetricAborted, models.MetricRewritten, models.MetricAllowed, models.MetricRemoved, models.MetricDNSQueries, models.MetricDNSDenied}})
	if err != nil {
		return nil, err
	}

	for _, row := range rows {
		// The bucket an hour belongs to is the last one that starts at or before it.
		at := time.Unix(row.Hour*3600, 0)
		i, _ := slices.BinarySearchFunc(snap.Buckets, at, func(b *Bucket, t time.Time) int { return cmp.Compare(b.Start.Unix(), t.Unix()) })
		if i == len(snap.Buckets) || !snap.Buckets[i].Start.Equal(at) {
			i--
		}

		if i < 0 {
			continue
		}

		counts := &snap.Buckets[i].Counts
		switch row.Name {
		case models.MetricBlocked:
			counts.Blocked += row.Value
		case models.MetricAborted:
			counts.Aborted += row.Value
		case models.MetricRewritten:
			counts.Rewritten += row.Value
		case models.MetricAllowed:
			counts.Allowed += row.Value
		case models.MetricRemoved:
			counts.Removed += row.Value
		case models.MetricDNSQueries:
			counts.DNSQueries += row.Value
		case models.MetricDNSDenied:
			counts.DNSDenied += row.Value
		}
	}

	for _, bucket := range snap.Buckets {
		snap.Totals.add(bucket.Counts)
	}

	hosts, err := r.db.Metrics.GetTopMetrics(ctx, &db.GetTopMetricsInput{Name: models.MetricHostBlocked, First: first, Last: last, Limit: topCount})
	if err != nil {
		return nil, err
	}

	for _, h := range hosts {
		snap.TopHosts = append(snap.TopHosts, &TopHost{Host: h.Key, Count: h.Value})
	}

	devices, err := r.db.Metrics.GetTopMetrics(ctx, &db.GetTopMetricsInput{Name: models.MetricDeviceBlocked, First: first, Last: last, Limit: topCount})
	if err != nil {
		return nil, err
	}

	known, err := r.db.Devices.GetDevices(ctx, &db.GetDevicesInput{})
	if err != nil {
		return nil, err
	}

	hostnames := make(map[string]string, len(known))
	for _, device := range known {
		hostnames[device.IP.String()] = device.Hostname
	}

	for _, d := range devices {
		device := &TopDevice{IP: d.Key, Name: hostnames[d.Key], Blocked: d.Value}

		snap.TopDevices = append(snap.TopDevices, device)
	}

	rules, err := r.db.Metrics.GetTopMetrics(ctx, &db.GetTopMetricsInput{Name: models.MetricRuleHits, First: first, Last: last, Limit: topCount})
	if err != nil {
		return nil, err
	}

	for _, rule := range rules {
		ruleset, text := models.SplitRuleKey(rule.Key)
		snap.TopRules = append(snap.TopRules, &TopRule{Ruleset: ruleset, Rule: text, Count: rule.Value})
	}

	return snap, nil
}

func (r *service) GetDeviceActivity(ctx context.Context, input *DeviceActivityInput) ([]*DeviceActivity, error) {
	if err := auth.RequireAdmin(ctx); err != nil {
		return nil, err
	}

	if err := r.flusher.Flush(ctx); err != nil {
		return nil, fmt.Errorf("saving counts before reading them: %w", err)
	}

	now := r.now()
	location := r.locationOr(input.Location)
	local := now.In(location)
	midnight := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, location)
	rows, err := r.db.Metrics.GetMetrics(ctx, &db.GetMetricsInput{First: midnight.Unix() / 3600, Last: now.Unix() / 3600, Names: []string{models.MetricDeviceBlocked, models.MetricDeviceRewritten}})
	if err != nil {
		return nil, err
	}

	todays := map[netip.Addr]*deviceToday{}
	for _, row := range rows {
		ip, err := netip.ParseAddr(row.Key)
		if err != nil {
			continue
		}

		if todays[ip] == nil {
			todays[ip] = &deviceToday{}
		}

		switch row.Name {
		case models.MetricDeviceBlocked:
			todays[ip].blocked += row.Value
		case models.MetricDeviceRewritten:
			todays[ip].rewritten += row.Value
		}
	}

	list := make([]*DeviceActivity, 0, len(todays))
	for ip, counts := range todays {
		list = append(list, &DeviceActivity{IP: ip, Blocked: counts.blocked, Rewritten: counts.rewritten})
	}

	slices.SortFunc(list, func(a, b *DeviceActivity) int { return a.IP.Compare(b.IP) })

	return list, nil
}

// locationOr returns where, or the host's time zone if it is nil.
func (r *service) locationOr(where *time.Location) *time.Location {
	if where == nil {
		return r.location
	}

	return where
}
