// Package models holds the types stored in the database, each with a Validate method, one file per model.
package models

import (
	"net/netip"
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
)

// Device is a device at IP, the hostname its network gave it when last looked up, and when it was last seen.
type Device struct {
	IP       netip.Addr
	Hostname string     // Empty when the network gives it none.
	LastSeen *time.Time // Nil if it was never seen.
}

// Validate returns a fault.Invalid error unless the device has an address.
func (d *Device) Validate() error {
	if !d.IP.IsValid() {
		return fault.Errorf(fault.Invalid, "device needs an IP address")
	}

	return nil
}
