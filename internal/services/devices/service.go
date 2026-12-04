// Package devices is the service for the devices silencio has seen: it checks who is asking and lists or forgets them.
package devices

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/models"
)

// Service is what the admin may do with the devices silencio has seen.
type Service interface {
	// GetDevices returns every device seen, most recently seen first.
	GetDevices(ctx context.Context) ([]*models.Device, error)

	// Delete forgets the device at ip until it is seen again; it returns a not found error if there is none.
	Delete(ctx context.Context, ip netip.Addr) error
}

type service struct {
	db *db.Client
}

// New returns the Service for the devices saved through dbClient.
func New(dbClient *db.Client) Service {
	return &service{db: dbClient}
}

func (s *service) GetDevices(ctx context.Context) ([]*models.Device, error) {
	if err := auth.RequireAdmin(ctx); err != nil {
		return nil, err
	}

	return s.db.Devices.GetDevices(ctx, &db.GetDevicesInput{Order: db.DevicesByLastSeen})
}

func (s *service) Delete(ctx context.Context, ip netip.Addr) error {
	if err := auth.RequireAdmin(ctx); err != nil {
		return err
	}

	if err := s.db.Devices.Delete(ctx, ip); err != nil {
		return fmt.Errorf("forgetting device: %w", err)
	}

	return nil
}
