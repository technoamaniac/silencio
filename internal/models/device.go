// Package models holds the types stored in the database, each with a Validate method, one file per model.
package models

import (
	"net/netip"
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
)

// Device is a device at IP and when it was last seen.
type Device struct {
	IP       netip.Addr
	LastSeen *time.Time // Nil if it was never seen.
}

// Validate returns a fault.Invalid error unless the device has an address.
func (d *Device) Validate() error {
	if !d.IP.IsValid() {
		return fault.Errorf(fault.Invalid, "device needs an IP address")
	}

	return nil
}
