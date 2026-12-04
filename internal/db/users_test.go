package db

import (
	"testing"

	"github.com/google/uuid"

	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

// newUser returns an admin named name with a new ID, saved in c.
func newUser(t *testing.T, c *Client, name string) *models.User {
	t.Helper()

	user := &models.User{ID: uuid.NewString(), Username: name, PasswordHash: "pbkdf2-sha256$1$c2FsdA$a2V5", Admin: true}
	if _, err := c.Users.Update(t.Context(), user); err != nil {
		t.Fatal(err)
	}

	return user
}

func TestUsers(t *testing.T) {
	c := newClient(t)
	ctx := t.Context()
	admin := newUser(t, c, "admin")
	sam := newUser(t, c, "sam")

	if got, err := c.Users.GetUsers(ctx); err != nil || !same(got, []*models.User{admin, sam}) {
		t.Errorf("GetUsers() = %+v, %v, want %+v by name", got, err, []*models.User{admin, sam})
	}

	byID, err := c.Users.GetUser(ctx, sam.ID)
	if err != nil || *byID != *sam {
		t.Errorf("GetUser(sam) = %+v, %v, want %+v", byID, err, sam)
	}

	for _, name := range []string{"admin", "Admin", "ADMIN"} {
		if got, err := c.Users.GetUserByUsername(ctx, name); err != nil || *got != *admin {
			t.Errorf("GetUserByUsername(%s) = %+v, %v, want the user named admin, whatever the case", name, got, err)
		}
	}

	if _, err := c.Users.GetUser(ctx, "nobody"); fault.KindOf(err) != fault.NotFound {
		t.Errorf("GetUser(nobody) = %v, want a not found error", err)
	}

	if _, err := c.Users.GetUserByUsername(ctx, "nobody"); fault.KindOf(err) != fault.NotFound {
		t.Errorf("GetUserByUsername(nobody) = %v, want a not found error", err)
	}

	sam.PasswordHash, sam.Admin = "", false
	if _, err := c.Users.Update(ctx, sam); err != nil {
		t.Fatal(err)
	}

	if got, err := c.Users.GetUser(ctx, sam.ID); err != nil || *got != *sam {
		t.Errorf("GetUser() after Update = %+v, %v, want %+v", got, err, sam)
	}

	for _, name := range []string{"admin", "Admin", "ADMIN"} {
		if _, err := c.Users.Update(ctx, &models.User{ID: uuid.NewString(), Username: name}); err == nil {
			t.Errorf("Update() of a second user named %s succeeded, want an error since names are unique whatever their case", name)
		}
	}

	if err := c.Users.Delete(ctx, sam.ID); err != nil {
		t.Fatal(err)
	}

	if err := c.Users.Delete(ctx, sam.ID); fault.KindOf(err) != fault.NotFound {
		t.Errorf("Delete(sam) twice = %v, want a not found error the second time", err)
	}
}
