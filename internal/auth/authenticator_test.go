package auth

import (
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
)

func TestAuthenticatorAuthenticate(t *testing.T) {
	clock := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m, a := newSessions(t, &clock)
	ctx := t.Context()

	session, err := m.CreateSession(ctx, adminCaller(t, m))
	if err != nil {
		t.Fatal(err)
	}

	caller, err := a.Authenticate(ctx, session.AccessToken)
	if err != nil || !caller.IsAdmin() || caller.GetSubject() != adminCaller(t, m).GetSubject() {
		t.Fatalf("Authenticate() = %v, %v, want the admin", caller, err)
	}

	tests := []struct {
		name  string
		token string
		after time.Duration // How long after signing in.
		want  fault.Kind    // 0 for success.
	}{
		{"the access token", session.AccessToken, 0, 0},
		{"at the end of its life", session.AccessToken, AccessTokenLife, 0},
		{"after its life", session.AccessToken, AccessTokenLife + time.Second, fault.Unauthorized},
		{"the refresh token in its place", session.RefreshToken, 0, fault.Unauthorized},
		{"an unknown token", "other", 0, fault.Unauthorized},
		{"no token", "", 0, fault.Unauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC).Add(tt.after)
			if _, err := a.Authenticate(ctx, tt.token); (tt.want == 0) != (err == nil) || (err != nil && fault.KindOf(err) != tt.want) {
				t.Errorf("Authenticate(%s) = %v, want kind %v", tt.name, err, tt.want)
			}
		})
	}

	clock = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	if err := m.db.Users.Delete(ctx, adminID(t, m)); err != nil {
		t.Fatal(err)
	}

	if _, err := a.Authenticate(ctx, session.AccessToken); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("Authenticate after the user was deleted = %v, want an unauthorized error", err)
	}
}
