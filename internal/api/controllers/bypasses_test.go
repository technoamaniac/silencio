package controllers

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

// fakeBypasses keeps bypasses in a map, refusing negative times and a second bypass for a device as the real service does.
type fakeBypasses map[netip.Addr]time.Duration

func (f fakeBypasses) GetBypasses(context.Context) ([]*models.Bypass, error) {
	ends := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

	return []*models.Bypass{{Kind: models.BypassEveryDevice}, {Kind: models.BypassOneDevice, DeviceIP: phone, EndsAt: &ends}}, nil
}

func (f fakeBypasses) SetBypass(_ context.Context, ip netip.Addr, d time.Duration) (*models.Bypass, error) {
	if d < 0 {
		return nil, fault.Errorf(fault.Invalid, "a bypass can't last %v", d)
	}

	if _, ok := f[ip]; ok {
		return nil, fault.Errorf(fault.Conflict, "%s is already bypassing silencio", ip)
	}

	f[ip] = d
	if !ip.IsValid() {
		return &models.Bypass{Kind: models.BypassEveryDevice}, nil
	}

	return &models.Bypass{Kind: models.BypassOneDevice, DeviceIP: ip}, nil
}

func (f fakeBypasses) EndBypass(_ context.Context, ip netip.Addr) error {
	if _, ok := f[ip]; !ok {
		return fault.Errorf(fault.NotFound, "%s isn't bypassed", ip)
	}

	delete(f, ip)

	return nil
}

func newBypassesMux(f fakeBypasses) *http.ServeMux {
	mux := http.NewServeMux()
	NewBypasses(f, slog.New(slog.DiscardHandler)).Register(mux)

	return mux
}

func TestBypassesList(t *testing.T) {
	w := httptest.NewRecorder()
	newBypassesMux(fakeBypasses{}).ServeHTTP(w, httptest.NewRequest("GET", "/api/bypasses", nil))

	list := decode[[]bypassInfo](t, w.Result())
	if len(list) != 2 || list[0].Kind != models.BypassEveryDevice || list[0].Device != "" || list[0].EndsAt != nil || list[1].Kind != models.BypassOneDevice || list[1].Device != phone.String() || list[1].EndsAt == nil {
		t.Errorf("bypasses = %+v, want every device's until the admin ends it, then the phone's with its end", list)
	}
}

func TestBypassesSetBypass(t *testing.T) {
	laptop := netip.MustParseAddr("192.168.1.21")
	tests := []struct {
		name, body string
		wantStatus int
		wantDevice netip.Addr
		wantFor    time.Duration // How long the device is bypassed for, -1 if the request fails.
	}{
		{"a device for 5 minutes", `{"device": "192.168.1.20", "seconds": 300}`, http.StatusCreated, phone, 5 * time.Minute},
		{"every device without an end", `{"device": "all", "seconds": 0}`, http.StatusCreated, netip.Addr{}, 0},
		{"a device already bypassing", `{"device": "192.168.1.21", "seconds": 300}`, http.StatusConflict, laptop, -1},
		{"not an address", `{"device": "phone", "seconds": 300}`, http.StatusBadRequest, netip.Addr{}, -1},
		{"no device", `{"seconds": 300}`, http.StatusBadRequest, netip.Addr{}, -1},
		{"no body", ``, http.StatusBadRequest, netip.Addr{}, -1},
		{"a negative time", `{"device": "all", "seconds": -5}`, http.StatusBadRequest, netip.Addr{}, -1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := fakeBypasses{laptop: time.Hour}
			w := httptest.NewRecorder()
			newBypassesMux(f).ServeHTTP(w, httptest.NewRequest("POST", "/api/bypasses", strings.NewReader(tt.body)))
			if w.Code != tt.wantStatus {
				t.Fatalf("POST /api/bypasses %s = %d, want %d", tt.body, w.Code, tt.wantStatus)
			}

			if got, ok := f[tt.wantDevice]; tt.wantFor >= 0 && (!ok || got != tt.wantFor) || tt.wantFor < 0 && (len(f) != 1 || f[laptop] != time.Hour) {
				t.Errorf("POST /api/bypasses %s bypassed %v, want %v for %v besides the laptop", tt.body, f, tt.wantDevice, tt.wantFor)
			}

			if tt.wantStatus == http.StatusCreated {
				want := bypassInfo{Kind: models.BypassEveryDevice}
				if tt.wantDevice.IsValid() {
					want = bypassInfo{Kind: models.BypassOneDevice, Device: tt.wantDevice.String()}
				}

				if got := decode[bypassInfo](t, w.Result()); got != want {
					t.Errorf("POST /api/bypasses %s answered %+v, want %+v", tt.body, got, want)
				}
			}
		})
	}
}

func TestBypassesEndBypass(t *testing.T) {
	f := fakeBypasses{phone: 0, {}: 0}
	for path, want := range map[string]int{"/api/bypasses/192.168.1.20": http.StatusNoContent, "/api/bypasses/all": http.StatusNoContent, "/api/bypasses/192.168.1.21": http.StatusNotFound, "/api/bypasses/phone": http.StatusBadRequest} {
		w := httptest.NewRecorder()
		newBypassesMux(f).ServeHTTP(w, httptest.NewRequest("DELETE", path, nil))
		if w.Code != want {
			t.Errorf("DELETE %s = %d, want %d", path, w.Code, want)
		}
	}

	if len(f) != 0 {
		t.Errorf("still bypassed after waking = %v, want none", f)
	}
}
