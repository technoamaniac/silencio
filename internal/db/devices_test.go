package db

import (
	"net/netip"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

var seen = time.Date(2026, 12, 2, 10, 30, 0, 0, time.UTC)

// at returns a pointer to t.
func at(t time.Time) *time.Time { return &t }

// newLaptop returns a second device, seen an hour before the phone.
func newLaptop() *models.Device {
	return &models.Device{IP: netip.MustParseAddr("10.0.0.3"), LastSeen: at(seen.Add(-time.Hour))}
}

func TestDevicesGetDevices(t *testing.T) {
	c := newClient(t)

	if got, err := c.Devices.GetDevices(t.Context(), &GetDevicesInput{}); err != nil || len(got) != 0 {
		t.Fatalf("GetDevices() on a new database = %+v, %v, want none", got, err)
	}

	phone, laptop := newPhone(), newLaptop()
	phone.LastSeen = at(seen)
	if _, err := c.Devices.Update(t.Context(), []*models.Device{laptop, phone}); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		input *GetDevicesInput
		want  []*models.Device
	}{
		{"every device by address", &GetDevicesInput{}, []*models.Device{phone, laptop}},
		{"every device by last seen", &GetDevicesInput{Order: DevicesByLastSeen}, []*models.Device{phone, laptop}},
		{"one address", &GetDevicesInput{IPs: []string{laptop.IP.String()}}, []*models.Device{laptop}},
		{"an address nothing has", &GetDevicesInput{IPs: []string{"10.0.0.9"}}, []*models.Device{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := c.Devices.GetDevices(t.Context(), tt.input); err != nil || !sameDevices(got, tt.want) {
				t.Errorf("GetDevices(%+v) = %+v, %v, want %+v", tt.input, got, err, tt.want)
			}
		})
	}

	// By last seen, the order follows the time and not the address.
	phone.LastSeen = at(seen.Add(-2 * time.Hour))
	if _, err := c.Devices.Update(t.Context(), []*models.Device{phone}); err != nil {
		t.Fatal(err)
	}

	if got, err := c.Devices.GetDevices(t.Context(), &GetDevicesInput{Order: DevicesByLastSeen}); err != nil || !sameDevices(got, []*models.Device{laptop, phone}) {
		t.Errorf("GetDevices(by last seen) after the phone was seen earlier = %+v, %v, want the laptop first", got, err)
	}
}

func TestDevicesUpdate(t *testing.T) {
	c := newClient(t)
	phone, laptop := newPhone(), newLaptop()

	// Devices that are not stored yet are created, in one batch.
	got, err := c.Devices.Update(t.Context(), []*models.Device{phone, laptop})
	if err != nil || !sameDevices(got, []*models.Device{phone, laptop}) {
		t.Fatalf("Update() = %+v, %v, want both devices back", got, err)
	}

	// One that is stored is replaced, and the other is left alone.
	phone.LastSeen = at(seen)
	if _, err := c.Devices.Update(t.Context(), []*models.Device{phone}); err != nil {
		t.Fatal(err)
	}

	if got, err := c.Devices.GetDevices(t.Context(), &GetDevicesInput{}); err != nil || !sameDevices(got, []*models.Device{phone, laptop}) {
		t.Errorf("GetDevices() after Update = %+v, %v, want the phone seen at %v and the laptop", got, err, seen)
	}
}

func TestDevicesDelete(t *testing.T) {
	c := newClient(t)
	if _, err := c.Devices.Update(t.Context(), []*models.Device{newPhone()}); err != nil {
		t.Fatal(err)
	}

	if err := c.Devices.Delete(t.Context(), newPhone().IP); err != nil {
		t.Fatal(err)
	}

	if err := c.Devices.Delete(t.Context(), newPhone().IP); fault.KindOf(err) != fault.NotFound {
		t.Errorf("Delete() of a device that is not stored = %v, want not found", err)
	}

	if got, err := c.Devices.GetDevices(t.Context(), &GetDevicesInput{}); err != nil || len(got) != 0 {
		t.Errorf("GetDevices() after deleting = %+v, %v, want none", got, err)
	}
}
