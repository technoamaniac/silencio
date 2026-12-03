package roster

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/db"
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
	return activity.Event{Time: at, Kind: activity.KindHTTP, Action: activity.Allowed, Client: activity.Client{IP: ip}}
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

func TestNameResolvesLiveAndAgainWhenTheHostnameIsOld(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var name atomic.Value
	var lookups atomic.Int32
	name.Store("phone.lan")
	r := newRoster(t, &name, &lookups)
	clock := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	var current atomic.Pointer[time.Time]
	current.Store(&clock)
	r.now = func() time.Time { return *current.Load() }
	go r.Run(ctx)

	if got := r.Name(phone); got != "" {
		t.Errorf("Name before the first lookup = %q, want empty and never waiting", got)
	}

	eventually(t, "the hostname", func() bool { return r.Name(phone) == "phone.lan" })

	// A fresh hostname is not looked up again, however often it is asked for.
	for range 5 {
		r.Name(phone)
		r.Record(seenFrom(phone, clock))
	}

	time.Sleep(20 * time.Millisecond)
	if got := lookups.Load(); got != 1 {
		t.Errorf("lookups = %d for a fresh hostname, want 1", got)
	}

	// Once it is old, the old name is served while the new one is fetched, so a change is reflected.
	name.Store("tablet.lan")
	later := clock.Add(hostnameTTL + time.Second)
	current.Store(&later)
	if got := r.Name(phone); got != "phone.lan" {
		t.Errorf("Name of an old hostname = %q, want the old one served at once", got)
	}

	eventually(t, "the new hostname", func() bool { return r.Name(phone) == "tablet.lan" })
}

func TestFlushSavesWhenDevicesWereLastSeen(t *testing.T) {
	var name atomic.Value
	var lookups atomic.Int32
	name.Store("")
	r := newRoster(t, &name, &lookups)

	earlier := time.Now().Add(-time.Hour).Truncate(time.Second).UTC()
	later := earlier.Add(time.Hour)
	r.Record(seenFrom(phone, earlier))
	r.Record(seenFrom(phone, later))
	r.Record(seenFrom(phone, earlier))    // An older event never moves it back.
	r.Record(activity.Event{Time: later}) // No client, so nobody to save.
	r.flush(t.Context())

	got, err := r.db.Devices.GetDevices(t.Context(), &db.GetDevicesInput{})
	if err != nil || len(got) != 1 || got[0].IP != phone || got[0].LastSeen == nil || !got[0].LastSeen.Equal(later) {
		t.Errorf("stored devices after flush = %+v, %v, want the phone last seen at %v", got, err, later)
	}

	r.flush(t.Context()) // Nothing new to save is not an error.
}
