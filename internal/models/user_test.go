package models

import (
	"strings"
	"testing"

	"github.com/technoamaniac/silencio/internal/fault"
)

func TestUserValidate(t *testing.T) {
	tests := []struct {
		name string
		user User
		ok   bool
	}{
		{"admin", User{Username: "admin", Admin: true}, true},
		{"with a password hash", User{Username: "sam", PasswordHash: "$2a$10$x"}, true},
		{"without a name", User{Admin: true}, false},
		{"name with a space", User{Username: "sam smith"}, false},
		{"name too long", User{Username: strings.Repeat("a", maxUsername+1)}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.user.Validate()
			if (err == nil) != tt.ok {
				t.Fatalf("%+v.Validate() = %v, want ok = %v", tt.user, err, tt.ok)
			}

			if err != nil && fault.KindOf(err) != fault.Invalid {
				t.Errorf("%+v.Validate() has kind %v, want invalid", tt.user, fault.KindOf(err))
			}
		})
	}
}
