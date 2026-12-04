package db

import (
	"slices"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

// ptr returns a pointer to v.
func ptr[T any](v T) *T { return &v }

func TestSessionsIndexTheirForeignKey(t *testing.T) {
	c := newClient(t)

	var name string
	err := c.sql.QueryRowContext(t.Context(), "SELECT name FROM pragma_index_list('sessions') WHERE name = 'sessions_user_id'").Scan(&name)
	if err != nil {
		t.Errorf("index on sessions.user_id = %v, want it to exist, since every foreign key is indexed", err)
	}
}

// newSession returns a session of userID that ends at expires.
func newSession(id, userID string, expires time.Time) *models.Session {
	return &models.Session{ID: id, UserID: userID, AccessHash: id + "-access", AccessExpiresAt: seen.Add(15 * time.Minute), RefreshHash: id + "-refresh", ExpiresAt: expires}
}

func TestSessionsGetAndUpdate(t *testing.T) {
	c := newClient(t)
	ctx := t.Context()
	user := newUser(t, c, "admin")
	live := newSession("live", user.ID, seen.Add(24*time.Hour))

	if _, err := c.Sessions.GetSession(ctx, &GetSessionInput{AccessHash: ptr("live-access")}); fault.KindOf(err) != fault.NotFound {
		t.Errorf("GetSession() on a new database = %v, want a not found error", err)
	}

	if _, err := c.Sessions.Update(ctx, live); err != nil {
		t.Fatal(err)
	}

	// Replacing the refresh token keeps the one before it, which is how a reused token is told from an unknown one.
	live.PreviousRefreshHash, live.RefreshHash = live.RefreshHash, "live-refresh-2"
	if _, err := c.Sessions.Update(ctx, live); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		input *GetSessionInput
		found bool
	}{
		{"by access hash", &GetSessionInput{AccessHash: ptr("live-access")}, true},
		{"by the current refresh hash", &GetSessionInput{RefreshHash: ptr("live-refresh-2")}, true},
		{"by the previous refresh hash", &GetSessionInput{RefreshHash: ptr("live-refresh")}, true},
		{"by an unknown hash", &GetSessionInput{AccessHash: ptr("nope")}, false},
		{"by a refresh hash that is the access hash", &GetSessionInput{RefreshHash: ptr("live-access")}, false},
		{"by nothing", &GetSessionInput{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := c.Sessions.GetSession(ctx, tt.input)
			if tt.found && (err != nil || *got != *live) {
				t.Errorf("GetSession(%+v) = %+v, %v, want %+v", tt.input, got, err, live)
			}

			if !tt.found && fault.KindOf(err) != fault.NotFound {
				t.Errorf("GetSession(%+v) = %+v, %v, want a not found error", tt.input, got, err)
			}
		})
	}
}

func TestGetSessions(t *testing.T) {
	c := newClient(t)
	ctx := t.Context()
	admin, sam := newUser(t, c, "admin"), newUser(t, c, "sam")
	later, sooner, other := newSession("later", admin.ID, seen.Add(48*time.Hour)), newSession("sooner", admin.ID, seen.Add(24*time.Hour)), newSession("other", sam.ID, seen.Add(36*time.Hour))

	for _, session := range []*models.Session{later, sooner, other} {
		if _, err := c.Sessions.Update(ctx, session); err != nil {
			t.Fatal(err)
		}
	}

	if got, err := c.Sessions.GetSessions(ctx, &GetSessionsInput{UserID: &admin.ID}); err != nil || !same(got, []*models.Session{sooner, later}) {
		t.Errorf("GetSessions(admin) = %+v, %v, want %+v, the one that ends soonest first", got, err, []*models.Session{sooner, later})
	}

	if got, err := c.Sessions.GetSessions(ctx, &GetSessionsInput{}); err != nil || !same(got, []*models.Session{sooner, other, later}) {
		t.Errorf("GetSessions() = %+v, %v, want every session by when it ends", got, err)
	}
}

func TestSessionsDelete(t *testing.T) {
	ctx := t.Context()
	tests := []struct {
		name  string
		input func(user *models.User) *DeleteSessionsInput
		gone  []string
	}{
		{"an empty input", func(*models.User) *DeleteSessionsInput { return &DeleteSessionsInput{} }, nil},
		{"by ID", func(*models.User) *DeleteSessionsInput { return &DeleteSessionsInput{ID: ptr("fresh")} }, []string{"fresh"}},
		{"by user", func(u *models.User) *DeleteSessionsInput { return &DeleteSessionsInput{UserID: &u.ID} }, []string{"fresh", "ended"}},
		{"by access hash", func(*models.User) *DeleteSessionsInput { return &DeleteSessionsInput{AccessHash: ptr("fresh-access")} }, []string{"fresh"}},
		{"by refresh hash", func(*models.User) *DeleteSessionsInput {
			return &DeleteSessionsInput{RefreshHash: ptr("ended-refresh")}
		}, []string{"ended"}},
		{"those that ended", func(*models.User) *DeleteSessionsInput { return &DeleteSessionsInput{ExpiredBefore: &seen} }, []string{"ended"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newClient(t)
			user, other := newUser(t, c, "admin"), newUser(t, c, "sam")
			for _, session := range []*models.Session{newSession("fresh", user.ID, seen.Add(24*time.Hour)), newSession("ended", user.ID, seen.Add(-time.Hour)), newSession("theirs", other.ID, seen.Add(24*time.Hour))} {
				if _, err := c.Sessions.Update(ctx, session); err != nil {
					t.Fatal(err)
				}
			}

			if err := c.Sessions.Delete(ctx, tt.input(user)); err != nil {
				t.Fatal(err)
			}

			for _, id := range []string{"fresh", "ended", "theirs"} {
				_, err := c.Sessions.GetSession(ctx, &GetSessionInput{AccessHash: ptr(id + "-access")})
				if wantGone := slices.Contains(tt.gone, id); wantGone != (fault.KindOf(err) == fault.NotFound) {
					t.Errorf("after deleting %s, GetSession(%s) = %v, want gone = %v", tt.name, id, err, wantGone)
				}
			}
		})
	}

	c := newClient(t)
	user := newUser(t, c, "admin")
	if _, err := c.Sessions.Update(ctx, newSession("fresh", user.ID, seen.Add(24*time.Hour))); err != nil {
		t.Fatal(err)
	}

	if err := c.Users.Delete(ctx, user.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := c.Sessions.GetSession(ctx, &GetSessionInput{AccessHash: ptr("fresh-access")}); fault.KindOf(err) != fault.NotFound {
		t.Errorf("GetSession() after its user was deleted = %v, want a not found error, as sessions go with their user", err)
	}
}
