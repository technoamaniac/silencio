// Package roster keeps the devices silencio has seen: their hostnames, looked up when first seen and again every hour, and when each was last seen, forgetting those unseen for 30 days or, when full, the least recently seen half.
package roster

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

const (
	lookupTimeout   = 3 * time.Second
	refreshInterval = time.Hour // How often every hostname is looked up again and old devices are forgotten.
	retention       = 30 * 24 * time.Hour
	flushInterval   = 10 * time.Second
	maxDevices      = 10000 // How many devices are kept before new ones wait for a refresh to forget the least recently seen half, so a flood of forged source addresses can't use up memory and disk.
)

// Roster is the set of devices seen, saved as they change; it is safe for concurrent use.
type Roster struct {
	db     *db.Client
	lookup func(ctx context.Context, ip netip.Addr) string // Resolves a hostname, or returns "".
	log    *slog.Logger
	now    func() time.Time

	// devices maps every device known, saved or not, to its *device: added once, then read for every event, as sync.Map suits.
	devices sync.Map
	count   atomic.Int64            // How many entries devices holds.
	mu      sync.Mutex              // Guards dirty.
	dirty   map[netip.Addr]struct{} // Devices changed since they were saved.
	lookups chan netip.Addr         // New devices waiting for a hostname.
}

// device is what the roster knows of one device, in atomic fields so that events read and update it without a lock.
type device struct {
	hostname atomic.Pointer[string] // Nil until looked up.
	lastSeen atomic.Int64           // Unix seconds, as it is saved; 0 if never seen.
}

// New returns a Roster saving through dbClient, which resolves hostnames with a reverse DNS lookup; it makes no database call until Run.
func New(dbClient *db.Client, log *slog.Logger) *Roster {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	return &Roster{db: dbClient, lookup: reverseLookup, log: log, now: time.Now, dirty: map[netip.Addr]struct{}{}, lookups: make(chan netip.Addr, 64)}
}

// Name returns the hostname saved for ip, or "" if it has none or is not known; it never waits.
func (r *Roster) Name(ip netip.Addr) string {
	if d, known := r.devices.Load(ip); known {
		return d.(*device).name()
	}

	return ""
}

// Record notes that event's client was seen, and has its hostname looked up if it is new; it never blocks.
func (r *Roster) Record(event activity.Event) {
	ip := event.Client.IP
	if !ip.IsValid() {
		return
	}

	value, known := r.devices.Load(ip)
	if !known {
		if r.count.Load() >= maxDevices {
			return
		}

		if value, known = r.devices.LoadOrStore(ip, &device{}); !known {
			r.count.Add(1)
			select {
			case r.lookups <- ip:
			default: // Too many at once; the refresh looks it up within the hour.
			}
		}
	}

	// Last seen is saved to the second, so only the first event of each second has anything to change.
	d, seen := value.(*device), event.Time.Unix()
	for {
		last := d.lastSeen.Load()
		if seen <= last {
			return
		}

		if d.lastSeen.CompareAndSwap(last, seen) {
			break
		}
	}

	r.markDirty(ip)
}

// Run loads the saved devices, then looks up new hostnames, saves changes every few seconds and looks every hostname up again each hour, until ctx ends and it saves once more.
func (r *Roster) Run(ctx context.Context) {
	r.load(ctx)

	var refreshing sync.WaitGroup
	flush := time.NewTicker(flushInterval)
	defer flush.Stop()

	refresh := time.NewTicker(refreshInterval)
	defer refresh.Stop()

	for {
		select {
		case ip := <-r.lookups:
			r.resolve(ctx, ip)
		case <-flush.C:
			r.flush(ctx)
		case <-refresh.C:
			refreshing.Add(1)
			go func() {
				defer refreshing.Done()

				r.refresh(ctx)
			}()
		case <-ctx.Done():
			refreshing.Wait()
			r.flush(context.WithoutCancel(ctx))

			return
		}
	}
}

// load reads the saved devices, keeping any seen since the program started.
func (r *Roster) load(ctx context.Context) {
	saved, err := r.db.Devices.GetDevices(ctx, &db.GetDevicesInput{})
	if err != nil {
		r.log.Warn("could not read the saved devices", "err", err)

		return
	}

	for _, model := range saved {
		loaded := &device{}
		loaded.hostname.Store(&model.Hostname)
		if model.LastSeen != nil {
			loaded.lastSeen.Store(model.LastSeen.Unix())
		}

		if value, known := r.devices.LoadOrStore(model.IP, loaded); known {
			value.(*device).hostname.CompareAndSwap(nil, &model.Hostname)
		} else {
			r.count.Add(1)
		}
	}
}

// resolve looks ip's hostname up and keeps it, saving it with the next flush if it changed.
func (r *Roster) resolve(ctx context.Context, ip netip.Addr) {
	lookupCtx, cancel := context.WithTimeout(ctx, lookupTimeout)
	name := r.lookup(lookupCtx, ip)
	cancel()

	if value, known := r.devices.Load(ip); known && value.(*device).name() != name {
		value.(*device).hostname.Store(&name)
		r.markDirty(ip)
	}
}

// refresh forgets the devices unseen for the retention period, or all but the most recently seen half when full, or deleted by the admin, and looks the hostname of the rest up again.
func (r *Roster) refresh(ctx context.Context) {
	saved, err := r.db.Devices.GetDevices(ctx, &db.GetDevicesInput{})
	if err != nil {
		r.log.Warn("could not refresh hostnames", "err", err)

		return
	}

	cutoff := r.now().Add(-retention)
	if r.count.Load() >= maxDevices && len(saved) > maxDevices/2 {
		slices.SortFunc(saved, func(a, b *models.Device) int { return seenAt(b).Compare(seenAt(a)) })
		if half := seenAt(saved[maxDevices/2]); half.After(cutoff) {
			cutoff = half
		}
	}

	kept := make(map[netip.Addr]struct{}, len(saved))
	for _, device := range saved {
		if device.LastSeen != nil && device.LastSeen.After(cutoff) {
			kept[device.IP] = struct{}{}

			continue
		}

		if err := r.db.Devices.Delete(ctx, device.IP); err != nil && fault.KindOf(err) != fault.NotFound {
			r.log.Warn("could not forget an old device", "err", err)
		}
	}

	// Holding mu keeps devices from being marked changed while those not changed are forgotten.
	r.mu.Lock()
	var ips []netip.Addr
	r.devices.Range(func(key, value any) bool {
		ip := key.(netip.Addr)
		if _, ok := kept[ip]; ok {
			ips = append(ips, ip)
		} else if _, unsaved := r.dirty[ip]; !unsaved && r.devices.CompareAndDelete(ip, value) {
			r.count.Add(-1)
		}

		return true
	})
	r.mu.Unlock()

	for _, ip := range ips {
		if ctx.Err() != nil {
			return
		}

		r.resolve(ctx, ip)
	}
}

// flush saves the devices that changed since the last flush; on failure they stay for the next.
func (r *Roster) flush(ctx context.Context) {
	r.mu.Lock()
	dirty := r.dirty
	r.dirty = map[netip.Addr]struct{}{}
	r.mu.Unlock()

	changed := make([]*models.Device, 0, len(dirty))
	for ip := range dirty {
		// A device forgotten by a refresh as it was seen again is added back by its next event.
		if value, known := r.devices.Load(ip); known {
			changed = append(changed, value.(*device).model(ip))
		}
	}

	if len(changed) == 0 {
		return
	}

	if _, err := r.db.Devices.Update(ctx, changed); err != nil {
		r.log.Warn("could not save the devices", "err", err)

		for _, device := range changed {
			r.markDirty(device.IP)
		}
	}
}

// markDirty notes that the device at ip has changed since it was saved.
func (r *Roster) markDirty(ip netip.Addr) {
	r.mu.Lock()
	r.dirty[ip] = struct{}{}
	r.mu.Unlock()
}

// name returns the device's hostname, or "" if it has none or wasn't looked up yet.
func (d *device) name() string {
	if name := d.hostname.Load(); name != nil {
		return *name
	}

	return ""
}

// model returns the device at ip as it is saved.
func (d *device) model(ip netip.Addr) *models.Device {
	m := &models.Device{IP: ip, Hostname: d.name()}
	if seen := d.lastSeen.Load(); seen != 0 {
		lastSeen := time.Unix(seen, 0).UTC()
		m.LastSeen = &lastSeen
	}

	return m
}

// seenAt returns when device was last seen, or the zero time if never.
func seenAt(device *models.Device) time.Time {
	if device.LastSeen == nil {
		return time.Time{}
	}

	return *device.LastSeen
}

// reverseLookup resolves a hostname from the network's own reverse DNS.
func reverseLookup(ctx context.Context, ip netip.Addr) string {
	names, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		return ""
	}

	return strings.TrimSuffix(names[0], ".")
}
