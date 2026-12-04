// Package livefeed is the service for the live feed: it checks who is asking and streams what silencio is doing.
package livefeed

import (
	"context"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/auth"
)

// Source is the memory of recent activity that the service reads from.
type Source interface {
	Subscribe(ctx context.Context, after int64) <-chan activity.Event
}

// Service is what the admin may see of the live feed.
type Service interface {
	// Subscribe returns the remembered events newer than after, oldest first, followed by live ones until ctx ends or the reader falls behind.
	Subscribe(ctx context.Context, after int64) (<-chan activity.Event, error)
}

type service struct {
	source Source
}

// New returns the Service that streams the events source keeps.
func New(source Source) Service {
	return &service{source: source}
}

func (s *service) Subscribe(ctx context.Context, after int64) (<-chan activity.Event, error) {
	if err := auth.RequireAdmin(ctx); err != nil {
		return nil, err
	}

	return s.source.Subscribe(ctx, after), nil
}
