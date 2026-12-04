package models

import (
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
)

func TestSessionValidate(t *testing.T) {
	complete := Session{ID: "s-1", UserID: "user-1", AccessHash: "abc", RefreshHash: "def"}
	tests := []struct {
		name string
		edit func(*Session)
		ok   bool
	}{
		{"complete", func(*Session) {}, true},
		{"without an ID", func(s *Session) { s.ID = "" }, false},
		{"without a user", func(s *Session) { s.UserID = "" }, false},
		{"without an access hash", func(s *Session) { s.AccessHash = "" }, false},
		{"without a refresh hash", func(s *Session) { s.RefreshHash = "" }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := complete
			tt.edit(&session)

			err := session.Validate()
			if (err == nil) != tt.ok || (err != nil && fault.KindOf(err) != fault.Invalid) {
				t.Errorf("%+v.Validate() = %v, want ok = %v and kind invalid otherwise", session, err, tt.ok)
			}
		})
	}
}

func TestSessionExpiry(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name                    string
		accessEnds, signInEnds  time.Time
		wantExpired, wantAccess bool
	}{
		{"both still live", now.Add(time.Minute), now.Add(time.Hour), false, false},
		{"both end now", now, now, false, false},
		{"access token ended", now.Add(-time.Second), now.Add(time.Hour), false, true},
		{"sign-in ended", now.Add(time.Minute), now.Add(-time.Second), true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Session{AccessExpiresAt: tt.accessEnds, ExpiresAt: tt.signInEnds}
			if got := s.IsExpired(now); got != tt.wantExpired {
				t.Errorf("IsExpired() = %v, want %v", got, tt.wantExpired)
			}

			if got := s.IsAccessExpired(now); got != tt.wantAccess {
				t.Errorf("IsAccessExpired() = %v, want %v", got, tt.wantAccess)
			}
		})
	}
}
