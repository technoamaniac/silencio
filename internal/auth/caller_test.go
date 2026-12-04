package auth

import (
	"testing"

	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

func TestGetCaller(t *testing.T) {
	ctx := WithCaller(t.Context(), NewUserCaller(models.User{Username: "sam", Admin: true}))
	if caller, err := GetCaller(ctx); err != nil || !caller.IsAdmin() {
		t.Errorf("GetCaller(with a caller) = %v, %v, want that caller", caller, err)
	}

	if _, err := GetCaller(t.Context()); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("GetCaller(without a caller) = %v, want an unauthorized error", err)
	}
}

func TestRequireAdmin(t *testing.T) {
	tests := []struct {
		name   string
		caller Caller
		want   fault.Kind // 0 for allowed.
	}{
		{"the admin", NewUserCaller(models.User{Username: "sam", Admin: true}), 0},
		{"a user who is not the admin", NewUserCaller(models.User{Username: "sam"}), fault.Unauthorized},
		{"no caller", nil, fault.Unauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			if tt.caller != nil {
				ctx = WithCaller(ctx, tt.caller)
			}

			if err := RequireAdmin(ctx); (tt.want == 0) != (err == nil) || (err != nil && fault.KindOf(err) != tt.want) {
				t.Errorf("RequireAdmin(%s) = %v, want kind %v", tt.name, err, tt.want)
			}
		})
	}
}
