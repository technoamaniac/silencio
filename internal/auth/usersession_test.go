package auth

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/limits"
	"github.com/technoamaniac/silencio/internal/models"
)

const secret = "Correct-Horse-9"

// openDB returns the database at path, closed when the test ends.
func openDB(t *testing.T, path string) *db.Client {
	t.Helper()

	conn, err := db.New(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() })

	return conn
}

// saveAdmin saves an admin whose password is secret in conn.
func saveAdmin(t *testing.T, conn *db.Client) {
	t.Helper()

	user := &models.User{ID: uuid.NewString(), Username: "admin", Admin: true}
	if err := user.SetPassword(secret); err != nil {
		t.Fatal(err)
	}

	if _, err := conn.Users.Update(t.Context(), user); err != nil {
		t.Fatal(err)
	}
}

// newSessions returns a manager and an authenticator on a new database that holds the admin, both on a clock the test sets.
func newSessions(t *testing.T, clock *time.Time) (*userSessionManager, *authenticator) {
	t.Helper()

	conn := openDB(t, filepath.Join(t.TempDir(), "silencio.db"))
	saveAdmin(t, conn)

	now := func() time.Time { return *clock }

	return newUserSessionManager(conn, now), newAuthenticator(conn, now)
}

// adminCaller returns the Caller for the admin saved in m's database.
func adminCaller(t *testing.T, m *userSessionManager) Caller {
	t.Helper()

	admin, err := m.db.Users.GetUserByUsername(t.Context(), "admin")
	if err != nil {
		t.Fatal(err)
	}

	return NewUserCaller(*admin)
}

// adminID returns the ID of the admin saved in m's database.
func adminID(t *testing.T, m *userSessionManager) string {
	t.Helper()

	admin, err := m.db.Users.GetUserByUsername(t.Context(), "admin")
	if err != nil {
		t.Fatal(err)
	}

	return admin.ID
}

func TestCreateSession(t *testing.T) {
	clock := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m, a := newSessions(t, &clock)

	session, err := m.CreateSession(t.Context(), adminCaller(t, m))
	if err != nil {
		t.Fatal(err)
	}

	caller, err := a.Authenticate(t.Context(), session.AccessToken)
	if err != nil || !caller.IsAdmin() || caller.GetSubject() != adminCaller(t, m).GetSubject() {
		t.Errorf("Authenticate after creating a session = %v, %v, want the admin", caller, err)
	}

	if stored, err := m.db.Sessions.GetSessions(t.Context(), &db.GetSessionsInput{UserID: ptr(adminID(t, m))}); err != nil || len(stored) != 1 {
		t.Errorf("sessions of the admin = %v, %v, want the one just made, kept under the admin's ID", stored, err)
	}

	if _, err := m.CreateSession(t.Context(), NewUserCaller(models.User{Username: "nobody"})); fault.KindOf(err) != fault.NotFound {
		t.Errorf("CreateSession() for a user who is not stored = %v, want a not found error", err)
	}

	if want := clock.Add(UserSessionLife); !session.Expires.Equal(want) || !session.AccessExpires.Equal(clock.Add(AccessTokenLife)) {
		t.Errorf("CreateSession() = %+v, want the sign-in to end %v and the access token %v on", session, want, AccessTokenLife)
	}
}

func TestCreateSessionEndsTheOldestBeyondTheLimit(t *testing.T) {
	clock := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m, a := newSessions(t, &clock)

	var made []*UserSession
	for range limits.SessionsPerUser + 2 {
		session, err := m.CreateSession(t.Context(), adminCaller(t, m))
		if err != nil {
			t.Fatal(err)
		}

		made = append(made, session)
		clock = clock.Add(time.Second)
	}

	for i, session := range made {
		_, err := a.Authenticate(t.Context(), session.AccessToken)
		if wantLive := i >= 2; wantLive != (err == nil) {
			t.Errorf("Authenticate(session %d of %d) = %v, want live = %v: only the newest %d are kept", i, len(made), err, wantLive, limits.SessionsPerUser)
		}
	}
}

func TestInvalidateSession(t *testing.T) {
	clock := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m, a := newSessions(t, &clock)
	ctx := t.Context()

	for name, use := range map[string][2]bool{"both tokens": {true, true}, "only the access token": {true, false}, "only the refresh token": {false, true}} {
		session, err := m.CreateSession(ctx, adminCaller(t, m))
		if err != nil {
			t.Fatal(err)
		}

		var access, refresh string
		if use[0] {
			access = session.AccessToken
		}

		if use[1] {
			refresh = session.RefreshToken
		}

		if err := m.InvalidateSession(ctx, access, refresh); err != nil {
			t.Fatal(err)
		}

		if _, err := a.Authenticate(ctx, session.AccessToken); fault.KindOf(err) != fault.Unauthorized {
			t.Errorf("Authenticate after signing out with %s = %v, want an unauthorized error", name, err)
		}

		if _, err := m.RefreshSession(ctx, session.RefreshToken); fault.KindOf(err) != fault.Unauthorized {
			t.Errorf("RefreshSession after signing out with %s = %v, want an unauthorized error", name, err)
		}

		if err := m.InvalidateSession(ctx, session.AccessToken, session.RefreshToken); err != nil {
			t.Errorf("InvalidateSession of a session already ended = %v, want no error", err)
		}
	}

	live, err := m.CreateSession(ctx, adminCaller(t, m))
	if err != nil {
		t.Fatal(err)
	}

	if err := m.InvalidateSession(ctx, "", ""); err != nil {
		t.Fatal(err)
	}

	if _, err := a.Authenticate(ctx, live.AccessToken); err != nil {
		t.Errorf("Authenticate after InvalidateSession with no tokens = %v, want the session kept", err)
	}
}

func TestRefreshSession(t *testing.T) {
	clock := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m, a := newSessions(t, &clock)
	ctx := t.Context()

	first, err := m.CreateSession(ctx, adminCaller(t, m))
	if err != nil {
		t.Fatal(err)
	}

	clock = clock.Add(AccessTokenLife + time.Minute)
	second, err := m.RefreshSession(ctx, first.RefreshToken)
	if err != nil {
		t.Fatalf("RefreshSession() = %v, want new tokens", err)
	}

	if second.AccessToken == first.AccessToken || second.RefreshToken == first.RefreshToken || !second.Expires.Equal(first.Expires) {
		t.Errorf("RefreshSession() = %+v after %+v, want new tokens and the same end, so refreshing never extends a sign-in", second, first)
	}

	if _, err := a.Authenticate(ctx, second.AccessToken); err != nil {
		t.Errorf("Authenticate(new access token) = %v, want the admin", err)
	}

	if _, err := a.Authenticate(ctx, first.AccessToken); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("Authenticate(old access token) = %v, want an unauthorized error, as refreshing replaces it", err)
	}

	// Presenting the refresh token that was swapped ends the sign-in, new tokens and all.
	if _, err := m.RefreshSession(ctx, first.RefreshToken); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("RefreshSession(old refresh token) = %v, want an unauthorized error", err)
	}

	if _, err := a.Authenticate(ctx, second.AccessToken); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("Authenticate(new access token) after a reused refresh token = %v, want an unauthorized error", err)
	}

	if _, err := m.RefreshSession(ctx, second.RefreshToken); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("RefreshSession(new refresh token) after a reused one = %v, want an unauthorized error", err)
	}

	if _, err := m.RefreshSession(ctx, "other"); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("RefreshSession(unknown token) = %v, want an unauthorized error", err)
	}
}

func TestSessionsEndAfterTheirLife(t *testing.T) {
	clock := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m, a := newSessions(t, &clock)
	ctx := t.Context()

	session, err := m.CreateSession(ctx, adminCaller(t, m))
	if err != nil {
		t.Fatal(err)
	}

	end := session.Expires
	for clock.Add(AccessTokenLife).Before(end) {
		clock = clock.Add(AccessTokenLife)
		if session, err = m.RefreshSession(ctx, session.RefreshToken); err != nil {
			t.Fatalf("RefreshSession() before the sign-in's life ended = %v, want new tokens", err)
		}

		if _, err := a.Authenticate(ctx, session.AccessToken); err != nil {
			t.Fatalf("Authenticate() before the sign-in's life ended = %v, want the admin", err)
		}
	}

	if session.AccessExpires.After(end) {
		t.Errorf("last access token expires %v, want no later than the sign-in's end %v", session.AccessExpires, end)
	}

	clock = end.Add(time.Second)
	if _, err := a.Authenticate(ctx, session.AccessToken); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("Authenticate after the sign-in ended = %v, want an unauthorized error", err)
	}

	if _, err := m.RefreshSession(ctx, session.RefreshToken); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("RefreshSession after the sign-in ended = %v, want an unauthorized error, so the password is needed again", err)
	}

	if _, err := m.CreateSession(ctx, adminCaller(t, m)); err != nil {
		t.Fatal(err)
	}

	hash := hashToken(session.AccessToken)
	if _, err := m.db.Sessions.GetSession(ctx, &db.GetSessionInput{AccessHash: &hash}); fault.KindOf(err) != fault.NotFound {
		t.Errorf("GetSession(ended session) after a new sign-in = %v, want it cleared away", err)
	}
}

func TestSessionsSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "silencio.db")
	conn := openDB(t, path)
	saveAdmin(t, conn)

	first := NewUserSessionManager(conn)
	admin, err := conn.Users.GetUserByUsername(t.Context(), "admin")
	if err != nil {
		t.Fatal(err)
	}

	session, err := first.CreateSession(t.Context(), NewUserCaller(*admin))
	if err != nil {
		t.Fatal(err)
	}

	again := openDB(t, path)
	if caller, err := NewAuthenticator(again).Authenticate(t.Context(), session.AccessToken); err != nil || !caller.IsAdmin() {
		t.Errorf("Authenticate after a restart = %v, %v, want the admin, since sessions are kept in the database", caller, err)
	}

	if _, err := NewUserSessionManager(again).RefreshSession(t.Context(), session.RefreshToken); err != nil {
		t.Errorf("RefreshSession after a restart = %v, want new tokens", err)
	}
}

func TestSessionsKeepOnlyTokenHashes(t *testing.T) {
	clock := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m, _ := newSessions(t, &clock)

	session, err := m.CreateSession(t.Context(), adminCaller(t, m))
	if err != nil {
		t.Fatal(err)
	}

	for name, token := range map[string]string{"access": session.AccessToken, "refresh": session.RefreshToken} {
		if _, err := m.db.Sessions.GetSession(t.Context(), &db.GetSessionInput{AccessHash: &token}); fault.KindOf(err) != fault.NotFound {
			t.Errorf("GetSession(%s token) = %v, want not found: only the hash of a token may be stored", name, err)
		}

		if _, err := m.db.Sessions.GetSession(t.Context(), &db.GetSessionInput{RefreshHash: &token}); fault.KindOf(err) != fault.NotFound {
			t.Errorf("GetSession(%s token as a refresh hash) = %v, want not found", name, err)
		}
	}

	hash := hashToken(session.AccessToken)
	if _, err := m.db.Sessions.GetSession(t.Context(), &db.GetSessionInput{AccessHash: &hash}); err != nil {
		t.Errorf("GetSession(hash of access token) = %v, want the session", err)
	}
}

// ptr returns a pointer to v.
func ptr[T any](v T) *T { return &v }
