// Package bypasses is the service for bypasses: it checks who is asking, then has a device or every device bypass silencio, or ends that.
package bypasses

import (
	"context"
	"net/netip"
	"time"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/models"
)

// Bypasser keeps the bypasses in effect, saved as they change.
type Bypasser interface {
	GetBypasses() []*models.Bypass
	SetBypass(ctx context.Context, ip netip.Addr, d time.Duration) (*models.Bypass, error)
	EndBypass(ctx context.Context, ip netip.Addr) error
}

// Service is what the admin may do with bypasses.
type Service interface {
	// GetBypasses returns the bypasses in effect, the one for every device first.
	GetBypasses(ctx context.Context) ([]*models.Bypass, error)

	// SetBypass has the device at ip, or every device if it is the zero Addr, bypass silencio for d, or until the admin ends it if d is 0; it returns an invalid error if d is negative, a conflict error if it is already bypassing and a not found error if no device is stored at ip.
	SetBypass(ctx context.Context, ip netip.Addr, d time.Duration) (*models.Bypass, error)

	// EndBypass ends the bypass for the device at ip, or the one for every device if it is the zero Addr; it returns a not found error if there is none.
	EndBypass(ctx context.Context, ip netip.Addr) error
}

type service struct {
	bypasser Bypasser
}

// New returns the Service for the bypasses bypasser keeps.
func New(bypasser Bypasser) Service {
	return &service{bypasser: bypasser}
}

func (s *service) GetBypasses(ctx context.Context) ([]*models.Bypass, error) {
	if err := auth.RequireAdmin(ctx); err != nil {
		return nil, err
	}

	return s.bypasser.GetBypasses(), nil
}

func (s *service) SetBypass(ctx context.Context, ip netip.Addr, d time.Duration) (*models.Bypass, error) {
	if err := auth.RequireAdmin(ctx); err != nil {
		return nil, err
	}

	return s.bypasser.SetBypass(ctx, ip, d)
}

func (s *service) EndBypass(ctx context.Context, ip netip.Addr) error {
	if err := auth.RequireAdmin(ctx); err != nil {
		return err
	}

	return s.bypasser.EndBypass(ctx, ip)
}
