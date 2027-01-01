package roster

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/limits"
	"github.com/technoamaniac/silencio/internal/models"
)

var phone = netip.MustParseAddr("10.0.0.23")

// newRoster returns a Roster on a new database whose lookups resolve to the current value of name and count how often they run.
func newRoster(t *testing.T, name *atomic.Value, lookups *atomic.Int32) *Roster {
	t.Helper()

	conn, err := db.New(t.Context(), filepath.Join(t.TempDir(), "silencio.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() })

	r := New(conn, nil)
	r.lookup = func(context.Context, netip.Addr) string {
		lookups.Add(1)

		return name.Load().(string)
	}

	return r
}

// seenFrom is an event from ip.
func seenFrom(ip netip.Addr, at time.Time) activity.Event {
	return activity.Event{Time: at, Kind: activity.KindHTTP, Action: activity.HTTPAllowed, Client: activity.Client{IP: ip}}
}

// eventually waits until check is true.
func eventually(t *testing.T, what string, check func() bool) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for !check() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}

		time.Sleep(5 * time.Millisecond)
	}
}

func TestRecordLooksUpNewDevicesAndSavesThem(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var name atomic.Value
	var lookups atomic.Int32
	name.Store("phone.lan")
	r := newRoster(t, &name, &lookups)
	go r.Run(ctx)

	if got := r.Name(phone); got != "" {
		t.Errorf("Name of an unknown device = %q, want empty and never waiting", got)
	}

	earlier := time.Now().Add(-time.Hour).Truncate(time.Second).UTC()
	later := earlier.Add(time.Hour)
	r.Record(seenFrom(phone, earlier))
	r.Record(seenFrom(phone, later))
	r.Record(seenFrom(phone, earlier))    // An older event never moves it back.
	r.Record(activity.Event{Time: later}) // No client, so nobody to save.
	eventually(t, "the hostname", func() bool { return r.Name(phone) == "phone.lan" })

	r.flush(t.Context())

	got, err := r.db.Devices.GetDevices(t.Context(), &db.GetDevicesInput{})
	if err != nil || len(got) != 1 || got[0].IP != phone || got[0].Hostname != "phone.lan" || got[0].LastSeen == nil || !got[0].LastSeen.Equal(later) {
		t.Errorf("stored devices after flush = %+v, %v, want the phone named phone.lan, last seen at %v", got, err, later)
	}

	if n := lookups.Load(); n != 1 {
		t.Errorf("lookups = %d for one new device seen many times, want 1", n)
	}

	r.flush(t.Context()) // Nothing new to save is not an error.
}

func TestRefreshLooksEveryHostnameUpAgain(t *testing.T) {
	var name atomic.Value
	var lookups atomic.Int32
	name.Store("phone.lan")
	r := newRoster(t, &name, &lookups)

	r.Record(seenFrom(phone, time.Now()))
	r.resolve(t.Context(), phone)
	r.flush(t.Context())

	name.Store("tablet.lan")
	r.refresh(t.Context())
	r.flush(t.Context())

	got, err := r.db.Devices.GetDevices(t.Context(), &db.GetDevicesInput{})
	if err != nil || len(got) != 1 || got[0].Hostname != "tablet.lan" || r.Name(phone) != "tablet.lan" {
		t.Errorf("devices after a refresh = %+v, %v, want the phone renamed tablet.lan", got, err)
	}

	// A device the admin deleted is forgotten, not saved again.
	if err := r.db.Devices.Delete(t.Context(), phone); err != nil {
		t.Fatal(err)
	}

	r.refresh(t.Context())
	r.flush(t.Context())

	if got, err := r.db.Devices.GetDevices(t.Context(), &db.GetDevicesInput{}); err != nil || len(got) != 0 || r.Name(phone) != "" {
		t.Errorf("devices after a refresh of a deleted device = %+v, %v, want none", got, err)
	}
}

func TestRefreshForgetsOldDevices(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	old, recent := now.Add(-retention-time.Hour), now.Add(-time.Hour)
	tablet, stranger := netip.MustParseAddr("10.0.0.24"), netip.MustParseAddr("10.0.0.99")
	full := make([]*models.Device, limits.Devices)
	for i := range full {
		seen := recent.Add(-time.Duration(i) * time.Second)
		full[i] = &models.Device{IP: netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), LastSeen: &seen}
	}

	tests := []struct {
		name  string
		saved []*models.Device
		full  bool             // Whether a new device must wait for the refresh.
		want  []*models.Device // The saved devices kept.
	}{
		{name: "unseen for thirty days", saved: []*models.Device{{IP: phone, LastSeen: &old}, {IP: tablet, LastSeen: &recent}}, want: []*models.Device{{IP: tablet}}},
		{name: "full, so the most recently seen half stays", saved: full, full: true, want: full[:limits.Devices/2]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var name atomic.Value
			var lookups atomic.Int32
			name.Store("")
			r := newRoster(t, &name, &lookups)
			r.now = func() time.Time { return now }
			if _, err := r.db.Devices.Update(t.Context(), tt.saved); err != nil {
				t.Fatal(err)
			}

			r.load(t.Context())
			r.Record(seenFrom(stranger, now))
			if _, known := r.devices.Load(stranger); known == tt.full {
				t.Errorf("new device kept before the refresh = %v, want %v", known, !tt.full)
			}

			r.refresh(t.Context())
			got, err := r.db.Devices.GetDevices(t.Context(), &db.GetDevicesInput{})
			byIP := func(a, b *models.Device) int { return a.IP.Compare(b.IP) }
			slices.SortFunc(got, byIP)
			want := slices.SortedFunc(slices.Values(tt.want), byIP)
			if err != nil || !slices.EqualFunc(got, want, func(a, b *models.Device) bool { return a.IP == b.IP }) {
				t.Errorf("devices after a refresh = %d (%v), want the %d seen most recently", len(got), err, len(want))
			}

			r.Record(seenFrom(stranger, now))
			held := 0
			r.devices.Range(func(any, any) bool {
				held++

				return true
			})

			if _, known := r.devices.Load(stranger); !known || r.count.Load() != int64(held) {
				t.Errorf("after the refresh, new device kept = %v and count = %d, want it kept and count %d", known, r.count.Load(), held)
			}
		})
	}
}

func TestRunLoadsSavedDevices(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var name atomic.Value
	var lookups atomic.Int32
	name.Store("")
	r := newRoster(t, &name, &lookups)
	if _, err := r.db.Devices.Update(ctx, []*models.Device{{IP: phone, Hostname: "phone.lan"}}); err != nil {
		t.Fatal(err)
	}

	go r.Run(ctx)

	eventually(t, "the saved hostname", func() bool { return r.Name(phone) == "phone.lan" })
}
