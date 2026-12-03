package models

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/technoamaniac/silencio/internal/fault"
)

// maxUsername is the longest username, in characters.
const maxUsername = 64

// User is someone who can sign in; PasswordHash is empty for a user whose password lives in the settings, and Admin may do everything.
type User struct {
	Username     string
	PasswordHash string
	Admin        bool
}

// Validate returns a fault.Invalid error unless the username has 1 to maxUsername characters and no space or control characters.
func (u *User) Validate() error {
	if n := utf8.RuneCountInString(u.Username); n == 0 || n > maxUsername {
		return fault.Errorf(fault.Invalid, "username must be 1 to %d characters, not %d", maxUsername, n)
	}

	if strings.IndexFunc(u.Username, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return fault.Errorf(fault.Invalid, "username %q has a space or control character", u.Username)
	}

	return nil
}
