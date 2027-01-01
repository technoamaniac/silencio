package bypasser

import (
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

var (
	phone  = netip.MustParseAddr("10.0.0.2")
	laptop = netip.MustParseAddr("10.0.0.3")
	every  = netip.Addr{}
	now    = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
)

// newDB returns a database holding the phone and the laptop, closed when the test ends.
func newDB(t testing.TB) *db.Client {
	t.Helper()

	c, err := db.New(t.Context(), filepath.Join(t.TempDir(), "silencio.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { c.Close() })

	if _, err := c.Devices.Update(t.Context(), []*models.Device{{IP: phone}, {IP: laptop}}); err != nil {
		t.Fatal(err)
	}

	return c
}

// newBypasser returns a Bypasser on database whose clock reads at.
func newBypasser(t testing.TB, database *db.Client, at time.Time) *Bypasser {
	t.Helper()

	s, err := New(t.Context(), database, nil)
	if err != nil {
		t.Fatal(err)
	}

	s.now = func() time.Time { return at }

	return s
}

// ipsOf returns the device of each bypass, in order.
func ipsOf(bypasses []*models.Bypass) []netip.Addr {
	ips := []netip.Addr{}
	for _, bypass := range bypasses {
		ips = append(ips, bypass.DeviceIP)
	}

	return ips
}

// saved returns the devices of the bypasses saved in database.
func saved(t *testing.T, database *db.Client) []netip.Addr {
	t.Helper()

	list, err := database.Bypasses.GetBypasses(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	return ipsOf(list)
}

func TestNew(t *testing.T) {
	database := newDB(t)
	ended, later := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	for _, bypass := range []*models.Bypass{{Kind: models.BypassEveryDevice}, {Kind: models.BypassOneDevice, DeviceIP: phone, EndsAt: &ended}, {Kind: models.BypassOneDevice, DeviceIP: laptop, EndsAt: &later}} {
		if _, err := database.Bypasses.Create(t.Context(), bypass); err != nil {
			t.Fatal(err)
		}
	}

	s, err := New(t.Context(), database, nil)
	if err != nil {
		t.Fatal(err)
	}

	if got := ipsOf(s.GetBypasses()); !slices.Equal(got, []netip.Addr{every, laptop}) {
		t.Errorf("GetBypasses() after New = %v, want every device's and the laptop's", got)
	}

	if got := saved(t, database); !slices.Equal(got, []netip.Addr{every, laptop}) {
		t.Errorf("saved bypasses after New = %v, want the phone's, which ended, forgotten", got)
	}
}

func TestIsBypassed(t *testing.T) {
	tests := []struct {
		name     string
		bypasses map[netip.Addr]time.Duration // How long each lasts from an hour ago, 0 until the admin ends it.
		client   netip.Addr
		want     bool
	}{
		{"no bypasses", nil, phone, false},
		{"the device", map[netip.Addr]time.Duration{phone: 0}, phone, true},
		{"another device", map[netip.Addr]time.Duration{laptop: 0}, phone, false},
		{"every device", map[netip.Addr]time.Duration{every: 2 * time.Hour}, phone, true},
		{"ended", map[netip.Addr]time.Duration{phone: 30 * time.Minute}, phone, false},
		{"the device as an IPv4-mapped address", map[netip.Addr]time.Duration{phone: 0}, netip.AddrFrom16(phone.As16()), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newBypasser(t, newDB(t), now.Add(-time.Hour))
			for ip, d := range tt.bypasses {
				if _, err := s.SetBypass(t.Context(), ip, d); err != nil {
					t.Fatal(err)
				}
			}

			s.now = func() time.Time { return now }
			if got := s.IsBypassed(tt.client); got != tt.want {
				t.Errorf("IsBypassed(%v) = %v, want %v", tt.client, got, tt.want)
			}
		})
	}
}

func TestGetBypasses(t *testing.T) {
	s := newBypasser(t, newDB(t), now)
	if got := s.GetBypasses(); got == nil || len(got) != 0 {
		t.Errorf("GetBypasses() with none = %#v, want an empty list", got)
	}

	for ip, d := range map[netip.Addr]time.Duration{laptop: time.Hour, phone: time.Minute, every: 0} {
		if _, err := s.SetBypass(t.Context(), ip, d); err != nil {
			t.Fatal(err)
		}
	}

	// A copy is returned, so changing it changes nothing kept.
	s.GetBypasses()[0].DeviceIP = laptop

	s.now = func() time.Time { return now.Add(30 * time.Minute) }
	if got := ipsOf(s.GetBypasses()); !slices.Equal(got, []netip.Addr{every, laptop}) {
		t.Errorf("GetBypasses() = %v, want every device's first, then the laptop's, without the phone's, which ended", got)
	}
}

func TestSetBypass(t *testing.T) {
	tests := []struct {
		name     string
		ip       netip.Addr
		d        time.Duration
		later    time.Duration // How long after the phone's bypass began SetBypass is called.
		wantEnds *time.Time
		wantKind *fault.Kind // Of the error SetBypass returns, nil if it succeeds.
	}{
		{"for a while", laptop, 5 * time.Minute, 0, new(now.Add(5 * time.Minute)), nil},
		{"without an end", laptop, 0, 0, nil, nil},
		{"every device", every, time.Hour, 0, new(now.Add(time.Hour)), nil},
		{"a device already bypassing", phone, time.Minute, 0, nil, new(fault.Conflict)},
		{"a device whose bypass ended", phone, time.Minute, time.Second, new(now.Add(time.Second + time.Minute)), nil},
		{"for a negative time", laptop, -time.Minute, 0, nil, new(fault.Invalid)},
		{"a device not stored", netip.MustParseAddr("10.0.0.9"), time.Minute, 0, nil, new(fault.NotFound)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			database := newDB(t)
			s := newBypasser(t, database, now)
			if _, err := s.SetBypass(t.Context(), phone, time.Second); err != nil {
				t.Fatal(err)
			}

			s.now = func() time.Time { return now.Add(tt.later) }
			got, err := s.SetBypass(t.Context(), tt.ip, tt.d)
			if tt.wantKind != nil {
				if fault.KindOf(err) != *tt.wantKind {
					t.Errorf("SetBypass(%v, %v) = %v, want an error of kind %v", tt.ip, tt.d, err, *tt.wantKind)
				}

				if kept := ipsOf(s.GetBypasses()); !slices.Equal(kept, []netip.Addr{phone}) {
					t.Errorf("GetBypasses() after a failed SetBypass = %v, want only the phone's", kept)
				}

				return
			}

			want := &models.Bypass{Kind: models.BypassOneDevice, DeviceIP: tt.ip, EndsAt: tt.wantEnds}
			if tt.ip == every {
				want.Kind = models.BypassEveryDevice
			}

			kept := s.GetBypasses()
			if err != nil || !sameBypass(got, want) || !slices.ContainsFunc(kept, func(k *models.Bypass) bool { return sameBypass(k, want) }) || !slices.Contains(saved(t, database), tt.ip) {
				t.Errorf("SetBypass(%v, %v) = %+v, %v, kept %+v, want %+v, kept and saved", tt.ip, tt.d, got, err, kept, want)
			}
		})
	}
}

func TestEndBypass(t *testing.T) {
	tests := []struct {
		name     string
		ip       netip.Addr
		notFound bool
		wantLeft []netip.Addr
	}{
		{"one device", phone, false, []netip.Addr{every}},
		{"every device", every, false, []netip.Addr{phone}},
		{"a device not bypassed", laptop, true, []netip.Addr{every, phone}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			database := newDB(t)
			s := newBypasser(t, database, now)
			for _, ip := range []netip.Addr{every, phone} {
				if _, err := s.SetBypass(t.Context(), ip, 0); err != nil {
					t.Fatal(err)
				}
			}

			if err := s.EndBypass(t.Context(), tt.ip); (fault.KindOf(err) == fault.NotFound) != tt.notFound || !tt.notFound && err != nil {
				t.Fatalf("EndBypass(%v) = %v, want a not found error: %v", tt.ip, err, tt.notFound)
			}

			if kept, stored := ipsOf(s.GetBypasses()), saved(t, database); !slices.Equal(kept, tt.wantLeft) || !slices.Equal(stored, tt.wantLeft) {
				t.Errorf("after End(%v), kept %v and saved %v, want %v", tt.ip, kept, stored, tt.wantLeft)
			}
		})
	}

	// A bypass that ended is no longer there to end.
	s := newBypasser(t, newDB(t), now)
	if _, err := s.SetBypass(t.Context(), phone, time.Minute); err != nil {
		t.Fatal(err)
	}

	s.now = func() time.Time { return now.Add(time.Hour) }
	if err := s.EndBypass(t.Context(), phone); fault.KindOf(err) != fault.NotFound {
		t.Errorf("EndBypass() of a bypass that ended = %v, want not found", err)
	}
}

func TestReload(t *testing.T) {
	database := newDB(t)
	s := newBypasser(t, database, time.Now())
	for _, ip := range []netip.Addr{phone, laptop} {
		if _, err := s.SetBypass(t.Context(), ip, 0); err != nil {
			t.Fatal(err)
		}
	}

	// Forgetting a device drops its bypass in the database, which the next reload brings here.
	if err := database.Devices.Delete(t.Context(), phone); err != nil {
		t.Fatal(err)
	}

	if err := s.reload(t.Context()); err != nil {
		t.Fatal(err)
	}

	if s.IsBypassed(phone) || !s.IsBypassed(laptop) {
		t.Errorf("after the phone was forgotten and a reload, IsBypassed() = %v for the phone and %v for the laptop, want false and true", s.IsBypassed(phone), s.IsBypassed(laptop))
	}
}

// sameBypass reports whether a and b are of the same kind, for the same device until the same time.
func sameBypass(a, b *models.Bypass) bool {
	return a.Kind == b.Kind && a.DeviceIP == b.DeviceIP && (a.EndsAt == nil) == (b.EndsAt == nil) && (a.EndsAt == nil || a.EndsAt.Equal(*b.EndsAt))
}
