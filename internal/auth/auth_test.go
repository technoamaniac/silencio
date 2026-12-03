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
