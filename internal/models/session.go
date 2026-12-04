package models

import (
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
)

// Session is a sign-in: the user it belongs to, the hashes (never the tokens) of its access token and its refresh token and of the refresh token before, and when each ends.
type Session struct {
	ID                  string
	UserID              string
	AccessHash          string
	AccessExpiresAt     time.Time
	RefreshHash         string
	PreviousRefreshHash string // "" until the refresh token has been replaced once.
	ExpiresAt           time.Time
}

// Validate returns a fault.Invalid error unless the session has an ID, a user and the hashes of both tokens.
func (s *Session) Validate() error {
	switch {
	case s.ID == "":
		return fault.Errorf(fault.Invalid, "session needs an ID")
	case s.UserID == "":
		return fault.Errorf(fault.Invalid, "session needs a user")
	case s.AccessHash == "" || s.RefreshHash == "":
		return fault.Errorf(fault.Invalid, "session needs the hashes of its access and refresh tokens")
	}

	return nil
}

// IsExpired reports whether the sign-in has ended by now, whatever its tokens say.
func (s *Session) IsExpired(now time.Time) bool {
	return now.After(s.ExpiresAt)
}

// IsAccessExpired reports whether the access token no longer works at now, because its own life or the sign-in's has ended.
func (s *Session) IsAccessExpired(now time.Time) bool {
	return now.After(s.AccessExpiresAt) || s.IsExpired(now)
}
