// Package bypasser keeps the bypasses the admin set, during which a device, or every device, goes around silencio unfiltered, and saves them so a restart keeps them.
package bypasser

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

// reloadInterval is how often the bypasses are read again, so one the database dropped with its device ends here too.
const reloadInterval = time.Minute

// Bypasser holds the bypasses; IsBypassed takes no lock, as every intercepted lookup and connection asks it.
type Bypasser struct {
	db  *db.Client
	log *slog.Logger
	now func() time.Time

	mu       sync.Mutex                                    // Serialises changes, so the database and memory agree.
	bypasses atomic.Pointer[map[netip.Addr]*models.Bypass] // By device, the zero Addr for every device; never modified once stored.
}

// New returns a Bypasser holding the bypasses saved through dbClient, forgetting those that ended; log may be nil.
func New(ctx context.Context, dbClient *db.Client, log *slog.Logger) (*Bypasser, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	b := &Bypasser{db: dbClient, log: log, now: time.Now}
	if err := b.reload(ctx); err != nil {
		return nil, err
	}

	return b, nil
}

// IsBypassed reports whether client, or every device, bypasses silencio now.
func (b *Bypasser) IsBypassed(client netip.Addr) bool {
	bypasses := *b.bypasses.Load()
	if len(bypasses) == 0 {
		return false
	}

	now := b.now()
	for _, ip := range [...]netip.Addr{{}, client.Unmap()} {
		if bypass := bypasses[ip]; bypass != nil && !bypass.HasEnded(now) {
			return true
		}
	}

	return false
}

// GetBypasses returns the bypasses that haven't ended, the one for every device first, then by address.
func (b *Bypasser) GetBypasses() []*models.Bypass {
	now := b.now()
	list := []*models.Bypass{}
	for _, bypass := range *b.bypasses.Load() {
		if !bypass.HasEnded(now) {
			kept := *bypass
			list = append(list, &kept)
		}
	}

	slices.SortFunc(list, func(a, b *models.Bypass) int { return a.DeviceIP.Compare(b.DeviceIP) })

	return list
}

// SetBypass has the device at ip, or every device if it is the zero Addr, bypass silencio for d, or until the admin ends it if d is 0; it returns a fault.Invalid error if d is negative, a fault.Conflict error if it is already bypassing and a fault.NotFound error if no device is stored at ip.
func (b *Bypasser) SetBypass(ctx context.Context, ip netip.Addr, d time.Duration) (*models.Bypass, error) {
	if d < 0 {
		return nil, fault.Errorf(fault.Invalid, "a bypass can't last %v", d)
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	// A bypass that ended but is still saved would stand in the way of the new one.
	now := b.now()
	if err := b.db.Bypasses.Delete(ctx, &db.DeleteBypassesInput{EndedBy: &now}); err != nil {
		return nil, fmt.Errorf("starting a bypass: %w", err)
	}

	bypass := &models.Bypass{Kind: models.BypassEveryDevice}
	if ip.IsValid() {
		bypass.Kind, bypass.DeviceIP = models.BypassOneDevice, ip.Unmap()
	}

	// The end is kept in whole seconds, as the database saves it, so memory and the database agree when it ends.
	if d > 0 {
		ends := now.Add(d).UTC().Truncate(time.Second)
		bypass.EndsAt = &ends
	}

	if _, err := b.db.Bypasses.Create(ctx, bypass); err != nil {
		return nil, fmt.Errorf("starting a bypass: %w", err)
	}

	b.change(func(bypasses map[netip.Addr]*models.Bypass) { bypasses[bypass.DeviceIP] = bypass })
	b.log.InfoContext(ctx, "bypassing silencio", "device", nameOf(bypass.DeviceIP), "ends_at", bypass.EndsAt)

	kept := *bypass

	return &kept, nil
}

// EndBypass ends the bypass for the device at ip, or the one for every device if it is the zero Addr; it returns a fault.NotFound error if there is none.
func (b *Bypasser) EndBypass(ctx context.Context, ip netip.Addr) error {
	ip = ip.Unmap()

	b.mu.Lock()
	defer b.mu.Unlock()

	if bypass := (*b.bypasses.Load())[ip]; bypass == nil || bypass.HasEnded(b.now()) {
		return fault.Errorf(fault.NotFound, "%s isn't bypassing silencio", nameOf(ip))
	}

	input := &db.DeleteBypassesInput{DeviceIP: &ip}
	if !ip.IsValid() {
		input = &db.DeleteBypassesInput{Kind: new(models.BypassEveryDevice)}
	}

	if err := b.db.Bypasses.Delete(ctx, input); err != nil {
		return fmt.Errorf("ending a bypass: %w", err)
	}

	b.change(func(bypasses map[netip.Addr]*models.Bypass) { delete(bypasses, ip) })
	b.log.InfoContext(ctx, "bypass ended", "device", nameOf(ip))

	return nil
}

// Run reads the bypasses again every minute until ctx ends.
func (b *Bypasser) Run(ctx context.Context) {
	ticker := time.NewTicker(reloadInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := b.reload(ctx); err != nil && ctx.Err() == nil {
				b.log.Warn("could not read the bypasses", "err", err)
			}
		case <-ctx.Done():
			return
		}
	}
}

// reload forgets the bypasses that ended and holds those saved.
func (b *Bypasser) reload(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.now()
	if err := b.db.Bypasses.Delete(ctx, &db.DeleteBypassesInput{EndedBy: &now}); err != nil {
		return fmt.Errorf("forgetting ended bypasses: %w", err)
	}

	saved, err := b.db.Bypasses.GetBypasses(ctx)
	if err != nil {
		return err
	}

	bypasses := make(map[netip.Addr]*models.Bypass, len(saved))
	for _, bypass := range saved {
		bypasses[bypass.DeviceIP] = bypass
	}

	b.bypasses.Store(&bypasses)

	return nil
}

// change stores a copy of the bypasses with edit applied and those that ended dropped; the caller holds mu.
func (b *Bypasser) change(edit func(map[netip.Addr]*models.Bypass)) {
	bypasses := maps.Clone(*b.bypasses.Load())
	edit(bypasses)

	now := b.now()
	maps.DeleteFunc(bypasses, func(_ netip.Addr, bypass *models.Bypass) bool { return bypass.HasEnded(now) })
	b.bypasses.Store(&bypasses)
}

// nameOf names the device at ip in logs and errors.
func nameOf(ip netip.Addr) string {
	if !ip.IsValid() {
		return "every device"
	}

	return ip.String()
}
