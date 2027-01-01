package models

import (
	"net/netip"
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
)

// BypassKind says which devices a bypass is for.
type BypassKind string

// The kinds of bypass.
const (
	BypassEveryDevice BypassKind = "every_device"
	BypassOneDevice   BypassKind = "device"
)

// Bypass is a time during which devices go around silencio unfiltered, every device or the one at DeviceIP, until EndsAt or, if it is nil, until the admin ends it.
type Bypass struct {
	Kind     BypassKind
	DeviceIP netip.Addr // Set only for BypassOneDevice.
	EndsAt   *time.Time
}

// Validate returns a fault.Invalid error unless the bypass has a known kind, an address exactly when it is for one device, and no end at the zero time.
func (b *Bypass) Validate() error {
	switch {
	case b.Kind != BypassEveryDevice && b.Kind != BypassOneDevice:
		return fault.Errorf(fault.Invalid, "bypass needs a kind, %q or %q", BypassEveryDevice, BypassOneDevice)
	case (b.Kind == BypassOneDevice) != b.DeviceIP.IsValid():
		return fault.Errorf(fault.Invalid, "bypass needs a device's address when it is for one device, and none otherwise")
	case b.EndsAt != nil && b.EndsAt.IsZero():
		return fault.Errorf(fault.Invalid, "bypass needs a time to end, or none to last until the admin ends it")
	}

	return nil
}

// HasEnded reports whether the bypass is over by now, which it is from the moment it ends.
func (b *Bypass) HasEnded(now time.Time) bool {
	return b.EndsAt != nil && !now.Before(*b.EndsAt)
}
