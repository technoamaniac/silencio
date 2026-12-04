package models

import (
	"net/netip"
	"testing"

	"github.com/technoamaniac/silencio/internal/fault"
)

func TestDeviceValidate(t *testing.T) {
	tests := []struct {
		name   string
		device Device
		ok     bool
	}{
		{"device", Device{IP: netip.MustParseAddr("10.0.0.2")}, true},
		{"IPv6 device", Device{IP: netip.MustParseAddr("fd00::2")}, true},
		{"without address", Device{}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.device.Validate()
			if (err == nil) != tt.ok {
				t.Fatalf("%+v.Validate() = %v, want ok = %v", tt.device, err, tt.ok)
			}

			if err != nil && fault.KindOf(err) != fault.Invalid {
				t.Errorf("%+v.Validate() has kind %v, want invalid", tt.device, fault.KindOf(err))
			}
		})
	}
}
