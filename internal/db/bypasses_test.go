package db

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

// newBypassClient returns a Client on a fresh database that holds the phone and the laptop, which bypasses need.
func newBypassClient(t *testing.T) *Client {
	t.Helper()

	c := newClient(t)
	if _, err := c.Devices.Update(t.Context(), []*models.Device{newPhone(), newLaptop()}); err != nil {
		t.Fatal(err)
	}

	return c
}

// bypassedIPs returns the device of each bypass stored, in order.
func bypassedIPs(t *testing.T, c *Client) []netip.Addr {
	t.Helper()

	list, err := c.Bypasses.GetBypasses(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	ips := []netip.Addr{}
	for _, bypass := range list {
		ips = append(ips, bypass.DeviceIP)
	}

	return ips
}

func TestBypassesGetBypasses(t *testing.T) {
	c := newBypassClient(t)

	if got := bypassedIPs(t, c); len(got) != 0 {
		t.Fatalf("GetBypasses() on a new database = %v, want none", got)
	}

	phone := &models.Bypass{Kind: models.BypassOneDevice, DeviceIP: newPhone().IP, EndsAt: at(seen)}
	everyDevice := &models.Bypass{Kind: models.BypassEveryDevice}
	for _, bypass := range []*models.Bypass{phone, everyDevice} {
		if _, err := c.Bypasses.Create(t.Context(), bypass); err != nil {
			t.Fatal(err)
		}
	}

	got, err := c.Bypasses.GetBypasses(t.Context())
	if err != nil || len(got) != 2 || *got[0] != *everyDevice || got[1].DeviceIP != phone.DeviceIP || !got[1].EndsAt.Equal(seen) {
		t.Errorf("GetBypasses() = %+v, %v, want the bypass for every device, then the phone's until %v", got, err, seen)
	}
}

func TestBypassesCreate(t *testing.T) {
	phone, laptop, everyDevice := newPhone().IP, newLaptop().IP, netip.Addr{}
	tests := []struct {
		name   string
		bypass *models.Bypass
		kind   *fault.Kind // Of the error Create returns, nil if it succeeds.
		want   []netip.Addr
	}{
		{"another device", &models.Bypass{Kind: models.BypassOneDevice, DeviceIP: laptop, EndsAt: at(seen)}, nil, []netip.Addr{everyDevice, phone, laptop}},
		{"a device already bypassing", &models.Bypass{Kind: models.BypassOneDevice, DeviceIP: phone}, new(fault.Conflict), []netip.Addr{everyDevice, phone}},
		{"every device again", &models.Bypass{Kind: models.BypassEveryDevice}, new(fault.Conflict), []netip.Addr{everyDevice, phone}},
		{"a device not stored", &models.Bypass{Kind: models.BypassOneDevice, DeviceIP: netip.MustParseAddr("10.0.0.9")}, new(fault.NotFound), []netip.Addr{everyDevice, phone}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newBypassClient(t)
			for _, bypass := range []*models.Bypass{{Kind: models.BypassEveryDevice}, {Kind: models.BypassOneDevice, DeviceIP: phone, EndsAt: at(seen)}} {
				if _, err := c.Bypasses.Create(t.Context(), bypass); err != nil {
					t.Fatal(err)
				}
			}

			got, err := c.Bypasses.Create(t.Context(), tt.bypass)
			if tt.kind != nil && fault.KindOf(err) != *tt.kind || tt.kind == nil && (err != nil || got != tt.bypass) {
				t.Errorf("Create(%+v) = %+v, %v, want it back, or an error of the kind the case names", tt.bypass, got, err)
			}

			if got := bypassedIPs(t, c); !slices.Equal(got, tt.want) {
				t.Errorf("GetBypasses() after Create(%+v) = %v, want %v", tt.bypass, got, tt.want)
			}
		})
	}
}

func TestBypassesDelete(t *testing.T) {
	phone, laptop, everyDevice := newPhone().IP, newLaptop().IP, netip.Addr{}
	tests := []struct {
		name  string
		input *DeleteBypassesInput
		kept  []netip.Addr
	}{
		{"nothing selected", &DeleteBypassesInput{}, []netip.Addr{everyDevice, phone, laptop}},
		{"one device", &DeleteBypassesInput{DeviceIP: &phone}, []netip.Addr{everyDevice, laptop}},
		{"every device", &DeleteBypassesInput{Kind: new(models.BypassEveryDevice)}, []netip.Addr{phone, laptop}},
		{"a device without one", &DeleteBypassesInput{DeviceIP: new(netip.MustParseAddr("10.0.0.9"))}, []netip.Addr{everyDevice, phone, laptop}},
		{"ended, keeping those without an end", &DeleteBypassesInput{EndedBy: at(seen)}, []netip.Addr{everyDevice, laptop}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newBypassClient(t)
			// The phone's bypass ended before seen, the laptop's ends after it and the one for every device lasts until the admin ends it.
			for _, bypass := range []*models.Bypass{{Kind: models.BypassEveryDevice}, {Kind: models.BypassOneDevice, DeviceIP: phone, EndsAt: at(seen.Add(-time.Minute))}, {Kind: models.BypassOneDevice, DeviceIP: laptop, EndsAt: at(seen.Add(time.Minute))}} {
				if _, err := c.Bypasses.Create(t.Context(), bypass); err != nil {
					t.Fatal(err)
				}
			}

			if err := c.Bypasses.Delete(t.Context(), tt.input); err != nil {
				t.Fatalf("Delete(%+v) = %v", tt.input, err)
			}

			if got := bypassedIPs(t, c); !slices.Equal(got, tt.kept) {
				t.Errorf("GetBypasses() after Delete(%+v) = %v, want %v", tt.input, got, tt.kept)
			}
		})
	}

	// Forgetting a device drops its bypass with it.
	c := newBypassClient(t)
	if _, err := c.Bypasses.Create(t.Context(), &models.Bypass{Kind: models.BypassOneDevice, DeviceIP: phone}); err != nil {
		t.Fatal(err)
	}

	if err := c.Devices.Delete(t.Context(), phone); err != nil {
		t.Fatal(err)
	}

	if got := bypassedIPs(t, c); len(got) != 0 {
		t.Errorf("GetBypasses() after forgetting the phone = %v, want none", got)
	}
}
