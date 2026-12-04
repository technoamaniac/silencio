package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/fault"
)

// Authenticator finds who a token belongs to; it is the one place a token becomes a Caller.
type Authenticator interface {
	// Authenticate returns the caller token belongs to, or an unauthorized error if it belongs to none.
	Authenticate(ctx context.Context, token string) (Caller, error)
}

type authenticator struct {
	db  *db.Client
	now func() time.Time
}

// NewAuthenticator returns the Authenticator for the access tokens of the sessions kept in dbClient.
func NewAuthenticator(dbClient *db.Client) Authenticator {
	return newAuthenticator(dbClient, time.Now)
}

func newAuthenticator(dbClient *db.Client, now func() time.Time) *authenticator {
	return &authenticator{db: dbClient, now: now}
}

// Authenticate looks the session up on every request, so signing out, a password change and the end of a sign-in take effect at once, not when the access token ends.
func (a *authenticator) Authenticate(ctx context.Context, token string) (Caller, error) {
	hash := hashToken(token)
	session, err := a.db.Sessions.GetSession(ctx, &db.GetSessionInput{AccessHash: &hash})
	if fault.KindOf(err) == fault.NotFound {
		return nil, ErrAdminRequired
	}

	if err != nil {
		return nil, fmt.Errorf("finding the session: %w", err)
	}

	if session.IsAccessExpired(a.now()) {
		return nil, ErrAdminRequired
	}

	user, err := a.db.Users.GetUser(ctx, session.UserID)
	if fault.KindOf(err) == fault.NotFound {
		return nil, ErrAdminRequired
	}

	if err != nil {
		return nil, fmt.Errorf("finding the user: %w", err)
	}

	return NewUserCaller(*user), nil
}
