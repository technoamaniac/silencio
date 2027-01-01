package models

import (
	"net/netip"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
)

func TestBypassValidate(t *testing.T) {
	ends := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	phone := netip.MustParseAddr("10.0.0.2")
	tests := []struct {
		name   string
		bypass Bypass
		ok     bool
	}{
		{"every device without an end", Bypass{Kind: BypassEveryDevice}, true},
		{"one device for a while", Bypass{Kind: BypassOneDevice, DeviceIP: phone, EndsAt: &ends}, true},
		{"without a kind", Bypass{DeviceIP: phone}, false},
		{"of an unknown kind", Bypass{Kind: "site"}, false},
		{"for one device without its address", Bypass{Kind: BypassOneDevice}, false},
		{"for every device with an address", Bypass{Kind: BypassEveryDevice, DeviceIP: phone}, false},
		{"an end at the zero time", Bypass{Kind: BypassEveryDevice, EndsAt: &time.Time{}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.bypass.Validate()
			if (err == nil) != tt.ok || (err != nil && fault.KindOf(err) != fault.Invalid) {
				t.Errorf("%+v.Validate() = %v, want ok = %v and kind invalid otherwise", tt.bypass, err, tt.ok)
			}
		})
	}
}

func TestBypassHasEnded(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	at := func(t time.Time) *time.Time { return &t }
	tests := []struct {
		name string
		ends *time.Time
		want bool
	}{
		{"without an end", nil, false},
		{"ends later", at(now.Add(time.Minute)), false},
		{"ends now", at(now), true},
		{"ended", at(now.Add(-time.Second)), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := (&Bypass{EndsAt: tt.ends}).HasEnded(now); got != tt.want {
				t.Errorf("HasEnded(%v) = %v, want %v", now, got, tt.want)
			}
		})
	}
}
