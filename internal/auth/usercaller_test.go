package auth

import (
	"testing"

	"github.com/technoamaniac/silencio/internal/models"
)

func TestUserCallerAdmin(t *testing.T) {
	for _, admin := range []bool{true, false} {
		if got := NewUserCaller(models.User{Username: "sam", Admin: admin}).IsAdmin(); got != admin {
			t.Errorf("NewUserCaller(Admin: %v).IsAdmin() = %v", admin, got)
		}
	}
}
