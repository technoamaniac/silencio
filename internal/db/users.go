package db

import (
	"context"
	"database/sql"

	"github.com/doug-martin/goqu/v9"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

// userFieldLabels are the columns scanUser reads, in order.
var userFieldLabels = []any{"id", "username", "password_hash", "admin"}

// Users is the queries on the people who can sign in.
type Users interface {
	// GetUsers returns every user, by username.
	GetUsers(ctx context.Context) ([]*models.User, error)

	// GetUser returns the user with id, or a fault.NotFound error if there is none.
	GetUser(ctx context.Context, id string) (*models.User, error)

	// GetUserByUsername returns the user named username, whatever its case, or a fault.NotFound error if there is none.
	GetUserByUsername(ctx context.Context, username string) (*models.User, error)

	// Update stores the user, replacing the one with its ID if there is one, and returns it.
	Update(ctx context.Context, user *models.User) (*models.User, error)

	// Delete forgets the user with id and their sessions, or returns a fault.NotFound error if there is none.
	Delete(ctx context.Context, id string) error
}

type users struct {
	conn *Conn
}

// NewUsers returns the Users that run on conn.
func NewUsers(conn *Conn) Users {
	return &users{conn: conn}
}

func (u *users) GetUsers(ctx context.Context) ([]*models.User, error) {
	rows, err := u.conn.Select("users").Select(userFieldLabels...).Order(goqu.C("username").Asc()).Executor().QueryContext(ctx)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading users: %w", err)
	}

	list, err := collect(rows, scanUser)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading users: %w", err)
	}

	return list, nil
}

func (u *users) GetUser(ctx context.Context, id string) (*models.User, error) {
	return u.getOne(ctx, goqu.C("id").Eq(id))
}

func (u *users) GetUserByUsername(ctx context.Context, username string) (*models.User, error) {
	return u.getOne(ctx, goqu.C("username").Eq(username))
}

// getOne returns the user that matches where, or a fault.NotFound error.
func (u *users) getOne(ctx context.Context, where goqu.Expression) (*models.User, error) {
	rows, err := u.conn.Select("users").Select(userFieldLabels...).Where(where).Limit(1).Executor().QueryContext(ctx)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading user: %w", err)
	}

	defer rows.Close()

	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, fault.Errorf(fault.Internal, "reading user: %w", err)
		}

		return nil, fault.Errorf(fault.NotFound, "user is not stored")
	}

	user, err := scanUser(rows)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading user: %w", err)
	}

	return user, nil
}

func (u *users) Update(ctx context.Context, user *models.User) (*models.User, error) {
	record := goqu.Record{
		"id":            user.ID,
		"username":      user.Username,
		"password_hash": user.PasswordHash,
		"admin":         user.Admin,
	}
	_, err := u.conn.Insert("users").Rows(record).
		OnConflict(goqu.DoUpdate("id", goqu.Record{
			"username":      goqu.L("excluded.username"),
			"password_hash": goqu.L("excluded.password_hash"),
			"admin":         goqu.L("excluded.admin"),
		})).
		Executor().ExecContext(ctx)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "saving user: %w", err)
	}

	return user, nil
}

func (u *users) Delete(ctx context.Context, id string) error {
	result, err := u.conn.Delete("users").Where(goqu.C("id").Eq(id)).Executor().ExecContext(ctx)
	if err != nil {
		return fault.Errorf(fault.Internal, "deleting user: %w", err)
	}

	if n, err := result.RowsAffected(); err != nil {
		return fault.Errorf(fault.Internal, "deleting user: %w", err)
	} else if n == 0 {
		return fault.Errorf(fault.NotFound, "user is not stored")
	}

	return nil
}

// scanUser reads the user in the current row of rows, which holds the userFieldLabels columns.
func scanUser(rows *sql.Rows) (*models.User, error) {
	var user models.User
	if err := rows.Scan(&user.ID, &user.Username, &user.PasswordHash, &user.Admin); err != nil {
		return nil, err
	}

	return &user, nil
}
