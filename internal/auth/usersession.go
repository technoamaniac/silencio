package auth

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

const (
	// UserSessionLife is how long a sign-in lasts at most, however often it is refreshed.
	UserSessionLife = 24 * time.Hour

	// AccessTokenLife is how long an access token works before the refresh token must be used.
	AccessTokenLife = 15 * time.Minute

	// MaxSessionsPerUser is how many sign-ins a user may have at once; a new one beyond it ends the oldest.
	MaxSessionsPerUser = 10
)

// errSessionEnded is what a token that no live session has gets back.
var errSessionEnded = fault.Errorf(fault.Unauthorized, "your session ended: sign in again")

// UserSession is a sign-in's tokens: the access token proves who is calling for a few minutes and the refresh token, used once, gets the next pair.
type UserSession struct {
	AccessToken   string
	AccessExpires time.Time
	RefreshToken  string
	Expires       time.Time // When the sign-in ends, whatever is refreshed.
}

// UserSessionManager keeps the sign-ins of callers who have proved who they are, and sends their tokens as cookies; it checks no passwords and finds no callers, which is the Authenticator's job.
type UserSessionManager interface {
	// CreateSession starts a session for caller, ending the user's oldest ones beyond MaxSessionsPerUser.
	CreateSession(ctx context.Context, caller Caller) (*UserSession, error)

	// RefreshSession swaps refreshToken for a new pair of tokens and ends the old refresh token; presenting one already swapped ends the whole sign-in, as it was probably copied.
	RefreshSession(ctx context.Context, refreshToken string) (*UserSession, error)

	// InvalidateSession ends the session that accessToken or refreshToken belongs to; ending one that does not exist does nothing.
	InvalidateSession(ctx context.Context, accessToken, refreshToken string) error

	// SetCookies sends session's tokens as cookies, each lasting as long as its token.
	SetCookies(w http.ResponseWriter, session *UserSession)

	// ClearCookies tells the browser to forget both cookies.
	ClearCookies(w http.ResponseWriter)

	// GetAccessToken returns the access token req carries, or "" if it has none.
	GetAccessToken(req *http.Request) string

	// GetRefreshToken returns the refresh token req carries, or "" if it has none.
	GetRefreshToken(req *http.Request) string
}

type userSessionManager struct {
	db  *db.Client
	now func() time.Time

	refreshing sync.Mutex // Makes a refresh read and replace the refresh token as one step.
}

// NewUserSessionManager returns the UserSessionManager that keeps its sessions in dbClient.
func NewUserSessionManager(dbClient *db.Client) UserSessionManager {
	return newUserSessionManager(dbClient, time.Now)
}

func newUserSessionManager(dbClient *db.Client, now func() time.Time) *userSessionManager {
	return &userSessionManager{db: dbClient, now: now}
}

func (m *userSessionManager) CreateSession(ctx context.Context, caller Caller) (*UserSession, error) {
	user, err := m.db.Users.GetUserByUsername(ctx, caller.GetSubject())
	if err != nil {
		return nil, fmt.Errorf("finding the user: %w", err)
	}

	now := m.now()
	stored := &models.Session{ID: uuid.NewString(), UserID: user.ID}
	session, err := m.issue(stored, now.Add(UserSessionLife), now)
	if err != nil {
		return nil, err
	}

	if _, err := m.db.Sessions.Update(ctx, stored); err != nil {
		return nil, fmt.Errorf("starting a session: %w", err)
	}

	if err := m.db.Sessions.Delete(ctx, &db.DeleteSessionsInput{ExpiredBefore: &now}); err != nil {
		return nil, fmt.Errorf("clearing old sessions: %w", err)
	}

	if err := m.endOldest(ctx, stored.UserID); err != nil {
		return nil, err
	}

	return session, nil
}

func (m *userSessionManager) RefreshSession(ctx context.Context, refreshToken string) (*UserSession, error) {
	m.refreshing.Lock()
	defer m.refreshing.Unlock()

	hash := hashToken(refreshToken)
	stored, err := m.db.Sessions.GetSession(ctx, &db.GetSessionInput{RefreshHash: &hash})
	if fault.KindOf(err) == fault.NotFound {
		return nil, errSessionEnded
	}

	if err != nil {
		return nil, fmt.Errorf("finding the session: %w", err)
	}

	now := m.now()
	if stored.IsExpired(now) || stored.RefreshHash != hash {
		if err := m.db.Sessions.Delete(ctx, &db.DeleteSessionsInput{ID: &stored.ID}); err != nil {
			return nil, fmt.Errorf("ending a session: %w", err)
		}

		return nil, errSessionEnded
	}

	stored.PreviousRefreshHash = stored.RefreshHash
	session, err := m.issue(stored, stored.ExpiresAt, now)
	if err != nil {
		return nil, err
	}

	if _, err := m.db.Sessions.Update(ctx, stored); err != nil {
		return nil, fmt.Errorf("refreshing a session: %w", err)
	}

	return session, nil
}

func (m *userSessionManager) InvalidateSession(ctx context.Context, accessToken, refreshToken string) error {
	var input db.DeleteSessionsInput
	if accessToken != "" {
		hash := hashToken(accessToken)
		input.AccessHash = &hash
	}

	if refreshToken != "" {
		hash := hashToken(refreshToken)
		input.RefreshHash = &hash
	}

	if err := m.db.Sessions.Delete(ctx, &input); err != nil {
		return fmt.Errorf("ending a session: %w", err)
	}

	return nil
}

// endOldest ends the sessions of userID that are beyond MaxSessionsPerUser, the oldest first.
func (m *userSessionManager) endOldest(ctx context.Context, userID string) error {
	sessions, err := m.db.Sessions.GetSessions(ctx, &db.GetSessionsInput{UserID: &userID})
	if err != nil {
		return fmt.Errorf("counting sessions: %w", err)
	}

	for _, old := range sessions[:max(0, len(sessions)-MaxSessionsPerUser)] {
		if err := m.db.Sessions.Delete(ctx, &db.DeleteSessionsInput{ID: &old.ID}); err != nil {
			return fmt.Errorf("ending an old session: %w", err)
		}
	}

	return nil
}

// issue puts the hashes of a new access token and refresh token in stored, which ends at expires, and returns the tokens.
func (m *userSessionManager) issue(stored *models.Session, expires, now time.Time) (*UserSession, error) {
	access, err := newToken()
	if err != nil {
		return nil, err
	}

	refresh, err := newToken()
	if err != nil {
		return nil, err
	}

	session := &UserSession{AccessToken: access, AccessExpires: now.Add(AccessTokenLife), RefreshToken: refresh, Expires: expires}
	if session.AccessExpires.After(expires) {
		session.AccessExpires = expires
	}

	stored.AccessHash, stored.AccessExpiresAt = hashToken(access), session.AccessExpires
	stored.RefreshHash, stored.ExpiresAt = hashToken(refresh), expires

	return session, stored.Validate()
}
