package livefeed

import (
	"context"
	"testing"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

func TestSubscribe(t *testing.T) {
	memory := activity.New(nil)
	memory.Record(activity.Event{Kind: activity.KindHTTP, Host: "one.example.com"})
	memory.Record(activity.Event{Kind: activity.KindHTTP, Host: "two.example.com"})
	svc := New(memory)

	admin := auth.WithCaller(t.Context(), auth.NewUserCaller(models.User{Username: "admin", Admin: true}))
	other := auth.WithCaller(t.Context(), auth.NewUserCaller(models.User{Username: "guest"}))

	tests := []struct {
		name string
		ctx  context.Context
		want fault.Kind
	}{
		{"no caller", t.Context(), fault.Unauthorized},
		{"not admin", other, fault.Unauthorized},
		{"admin", admin, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(tt.ctx)
			defer cancel()

			stream, err := svc.Subscribe(ctx, 1)
			if tt.want != 0 {
				if fault.KindOf(err) != tt.want || stream != nil {
					t.Errorf("Subscribe() = %v, %v, want a %v error", stream, err, tt.want)
				}

				return
			}

			if err != nil {
				t.Fatalf("Subscribe() error = %v", err)
			}

			if event := <-stream; event.Host != "two.example.com" {
				t.Errorf("first event = %q, want two.example.com, the one after id 1", event.Host)
			}
		})
	}
}
