package models

import (
	"strings"
	"testing"

	"github.com/technoamaniac/silencio/internal/fault"
)

func TestUserValidate(t *testing.T) {
	id := "user-1"
	withPassword := User{ID: id, Username: "sam"}
	if err := withPassword.SetPassword("Correct-Horse-9"); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		user User
		ok   bool
	}{
		{"admin", User{ID: id, Username: "admin", Admin: true}, true},
		{"with a password hash", withPassword, true},
		{"without an id", User{Username: "admin"}, false},
		{"without a name", User{ID: id, Admin: true}, false},
		{"name with a space", User{ID: id, Username: "sam smith"}, false},
		{"name of the longest length", User{ID: id, Username: strings.Repeat("a", 64)}, true},
		{"name with dots, hyphens and underscores", User{ID: id, Username: "sam.smith_2-b"}, true},
		{"name starting with a dot", User{ID: id, Username: ".sam"}, false},
		{"name with an at sign", User{ID: id, Username: "sam@example.com"}, false},
		{"name with a non-ASCII letter", User{ID: id, Username: "sám"}, false},
		{"name too long", User{ID: id, Username: strings.Repeat("a", 65)}, false},
		{"hash of another scheme", User{ID: id, Username: "sam", PasswordHash: "$2a$10$x"}, false},
		{"malformed hash", User{ID: id, Username: "sam", PasswordHash: "pbkdf2-sha256$many$salt$key"}, false},
		{"hash with fewer iterations", User{ID: id, Username: "sam", PasswordHash: strings.Replace(withPassword.PasswordHash, "$600000$", "$1000$", 1)}, false},
		{"hash with a one-byte key", User{ID: id, Username: "sam", PasswordHash: withPassword.PasswordHash[:strings.LastIndex(withPassword.PasswordHash, "$")] + "$AA"}, false},
		{"hash with a short salt", User{ID: id, Username: "sam", PasswordHash: "pbkdf2-sha256$600000$AA$" + withPassword.PasswordHash[strings.LastIndex(withPassword.PasswordHash, "$")+1:]}, false},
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

func TestUserPassword(t *testing.T) {
	var user User
	for name, weak := range map[string]string{"too short": "Ab1-short", "one class": "alllowercaseletters", "two classes": "lowercase and spaces", "two classes, digits": "lowercase12345678", "too long": strings.Repeat("Ab1-", 33)} {
		if err := user.SetPassword(weak); fault.KindOf(err) != fault.Invalid || user.PasswordHash != "" {
			t.Errorf("SetPassword(%s: %q) = %v, hash %q, want an invalid error and no hash", name, weak, err, user.PasswordHash)
		}
	}

	if err := user.SetPassword("Correct-Horse-9"); err != nil {
		t.Fatal(err)
	}

	var other User
	if err := other.SetPassword("Correct-Horse-9"); err != nil || other.PasswordHash == user.PasswordHash {
		t.Errorf("the same password hashed twice gave %q and %q (%v), want different salts", user.PasswordHash, other.PasswordHash, err)
	}

	for password, want := range map[string]bool{"Correct-Horse-9": true, "wrong horse": false, "": false} {
		if got := user.IsPasswordValid(password); got != want {
			t.Errorf("IsPasswordValid(%q) = %v, want %v", password, got, want)
		}
	}

	if user.IsPasswordValid(strings.Repeat("Ab1-", 33)) {
		t.Error("IsPasswordValid(a password over the maximum) = true, want false")
	}

	if (&User{Username: "sam"}).IsPasswordValid("") {
		t.Error("IsPasswordValid(\"\") = true for a user with no password, want false")
	}
}
