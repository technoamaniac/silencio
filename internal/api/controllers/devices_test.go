package controllers

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/services"
)

var phone = netip.MustParseAddr("192.168.1.20")

// fakeDevices holds two devices in memory and records the ones forgotten.
type fakeDevices struct{ forgotten []string }

func (*fakeDevices) GetDevices(context.Context) ([]*models.Device, error) {
	seen := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	earlier := seen.Add(-time.Hour)

	return []*models.Device{{IP: phone, Hostname: "phone.lan", LastSeen: &seen}, {IP: netip.MustParseAddr("192.168.1.21"), LastSeen: &earlier}}, nil
}

func (f *fakeDevices) Delete(_ context.Context, ip netip.Addr) error {
	f.forgotten = append(f.forgotten, ip.String())

	return nil
}

func TestDevicesList(t *testing.T) {
	mux := http.NewServeMux()
	NewDevices(&services.Catalog{Devices: &fakeDevices{}, Metrics: fakeMetrics{}}, slog.New(slog.DiscardHandler)).Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/devices", nil))

	list := decode[[]struct {
		IP, Hostname string
		Today        struct{ Blocked, Rewritten int64 }
	}](t, w.Result())
	if len(list) != 2 || list[0].IP != "192.168.1.20" || list[0].Hostname != "phone.lan" || list[0].Today.Blocked != 3 {
		t.Errorf("devices = %+v, want them in the order the service gave, the phone with its hostname and what was blocked", list)
	}

	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/devices?tz=Not/AZone", nil))
	if w.Code != http.StatusBadRequest {
		t.Errorf("GET /api/devices?tz=Not/AZone = %d, want 400", w.Code)
	}

	if list[1].IP != "192.168.1.21" || list[1].Hostname != "" || list[1].Today.Blocked != 0 {
		t.Errorf("devices[1] = %+v, want a device with no hostname and nothing counted listed too", list[1])
	}
}

func TestDevicesDelete(t *testing.T) {
	f := &fakeDevices{}
	mux := http.NewServeMux()
	NewDevices(&services.Catalog{Devices: f, Metrics: fakeMetrics{}}, slog.New(slog.DiscardHandler)).Register(mux)

	for path, want := range map[string]int{"/api/devices/192.168.1.20": http.StatusNoContent, "/api/devices/phone": http.StatusBadRequest} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("DELETE", path, nil))

		if w.Code != want {
			t.Errorf("DELETE %s = %d, want %d", path, w.Code, want)
		}
	}

	if !slices.Equal(f.forgotten, []string{"192.168.1.20"}) {
		t.Errorf("forgotten = %v, want only the phone", f.forgotten)
	}
}
