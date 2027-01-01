package db

import (
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"

	"github.com/technoamaniac/silencio/internal/models"
)

// same reports whether a and b hold equal values, whatever their addresses.
func same[T comparable](a, b []*T) bool {
	return slices.EqualFunc(a, b, func(x, y *T) bool { return *x == *y })
}

// sameDevices reports whether a and b hold equal devices, whatever their addresses.
func sameDevices(a, b []*models.Device) bool {
	return slices.EqualFunc(a, b, func(x, y *models.Device) bool {
		return x.IP == y.IP && x.Hostname == y.Hostname && (x.LastSeen == nil) == (y.LastSeen == nil) && (x.LastSeen == nil || x.LastSeen.Equal(*y.LastSeen))
	})
}

// newPhone returns a device a test may change.
func newPhone() *models.Device {
	return &models.Device{IP: netip.MustParseAddr("10.0.0.2"), Hostname: "phone.lan"}
}

// newClient returns a Client on a fresh database that is closed when the test ends.
func newClient(t *testing.T) *Client {
	t.Helper()

	c, err := New(t.Context(), filepath.Join(t.TempDir(), "silencio.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { c.Close() })

	return c
}

func TestNewCreatesTheSchemaOnceAndKeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "silencio.db")
	c, err := New(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.Devices.Update(t.Context(), []*models.Device{newPhone()}); err != nil {
		t.Fatal(err)
	}

	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	c, err = New(t.Context(), path)
	if err != nil {
		t.Fatalf("reopening: %v", err)
	}

	defer c.Close()

	devices, err := c.Devices.GetDevices(t.Context(), &GetDevicesInput{})
	if err != nil || len(devices) != 1 || !sameDevices(devices, []*models.Device{newPhone()}) {
		t.Errorf("GetDevices() after reopening = %+v, %v, want [%+v]", devices, err, newPhone())
	}

	var version int
	if err := c.sql.QueryRowContext(t.Context(), "PRAGMA user_version").Scan(&version); err != nil || version != 2 {
		t.Errorf("user_version = %d, %v, want 2, the last migration", version, err)
	}
}

func TestInTx(t *testing.T) {
	errStop := errors.New("stop")
	counts := []*models.Metric{{Hour: 1, Name: "blocked", Value: 2}}

	tests := []struct {
		name        string
		fn          func(tx *Client) error
		wantErr     error
		wantDevices int
		wantMetrics int
	}{
		{"commits when fn returns nil", func(tx *Client) error {
			if _, err := tx.Devices.Update(t.Context(), []*models.Device{newPhone()}); err != nil {
				return err
			}

			return tx.Metrics.Update(t.Context(), counts)
		}, nil, 1, 1},
		{"undoes everything when fn fails", func(tx *Client) error {
			if _, err := tx.Devices.Update(t.Context(), []*models.Device{newPhone()}); err != nil {
				return err
			}

			if err := tx.Metrics.Update(t.Context(), counts); err != nil {
				return err
			}

			return errStop
		}, errStop, 0, 0},
		{"joins a nested InTx", func(tx *Client) error {
			return tx.InTx(t.Context(), func(inner *Client) error {
				_, err := inner.Devices.Update(t.Context(), []*models.Device{newPhone()})

				return err
			})
		}, nil, 1, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newClient(t)
			if err := c.InTx(t.Context(), tt.fn); !errors.Is(err, tt.wantErr) {
				t.Fatalf("InTx() = %v, want %v", err, tt.wantErr)
			}

			devices, err := c.Devices.GetDevices(t.Context(), &GetDevicesInput{})
			if err != nil || len(devices) != tt.wantDevices {
				t.Errorf("GetDevices() = %+v, %v, want %d", devices, err, tt.wantDevices)
			}

			hours, err := c.Metrics.GetMetrics(t.Context(), &GetMetricsInput{Last: 10})
			if err != nil || len(hours) != tt.wantMetrics {
				t.Errorf("Metrics.GetMetrics() = %+v, %v, want %d", hours, err, tt.wantMetrics)
			}
		})
	}
}
