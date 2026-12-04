package db

import (
	"context"
	"database/sql"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

// sessionFieldLabels are the columns scanSession reads, in order.
var sessionFieldLabels = []any{"id", "user_id", "access_hash", "access_expires_at", "refresh_hash", "previous_refresh_hash", "expires_at"}

// GetSessionInput says which session to read: the one whose access token hashes to AccessHash, or whose refresh token, or the one before it, hashes to RefreshHash; set one.
type GetSessionInput struct {
	AccessHash  *string
	RefreshHash *string
}

// GetSessionsInput says whose sessions to read: those of UserID, if set; every session if not.
type GetSessionsInput struct {
	UserID *string
}

// DeleteSessionsInput says which sessions to drop: the one with ID, those of UserID, the one with AccessHash or RefreshHash as its current hash, and those that ended before ExpiredBefore; a field left nil selects none.
type DeleteSessionsInput struct {
	ID            *string
	UserID        *string
	AccessHash    *string
	RefreshHash   *string
	ExpiredBefore *time.Time
}

// Sessions is the queries on the sign-ins silencio keeps.
type Sessions interface {
	// GetSessions returns the sessions that match input, the ones that end soonest first.
	GetSessions(ctx context.Context, input *GetSessionsInput) ([]*models.Session, error)

	// GetSession returns the session that matches input, or a fault.NotFound error if there is none.
	GetSession(ctx context.Context, input *GetSessionInput) (*models.Session, error)

	// Update stores the session, replacing the one with its ID if there is one, and returns it.
	Update(ctx context.Context, session *models.Session) (*models.Session, error)

	// Delete drops every session that matches input, and none if it is empty.
	Delete(ctx context.Context, input *DeleteSessionsInput) error
}

type sessions struct {
	conn *Conn
}

// NewSessions returns the Sessions that run on conn.
func NewSessions(conn *Conn) Sessions {
	return &sessions{conn: conn}
}

func (s *sessions) GetSessions(ctx context.Context, input *GetSessionsInput) ([]*models.Session, error) {
	query := s.conn.Select("sessions").Select(sessionFieldLabels...).Order(goqu.C("expires_at").Asc(), goqu.C("id").Asc())
	if input.UserID != nil {
		query = query.Where(goqu.C("user_id").Eq(*input.UserID))
	}

	rows, err := query.Executor().QueryContext(ctx)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading sessions: %w", err)
	}

	list, err := collect(rows, scanSession)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading sessions: %w", err)
	}

	return list, nil
}

func (s *sessions) GetSession(ctx context.Context, input *GetSessionInput) (*models.Session, error) {
	var matches []goqu.Expression
	if input.AccessHash != nil {
		matches = append(matches, goqu.C("access_hash").Eq(*input.AccessHash))
	}

	if input.RefreshHash != nil {
		matches = append(matches, goqu.C("refresh_hash").Eq(*input.RefreshHash), goqu.C("previous_refresh_hash").Eq(*input.RefreshHash))
	}

	if len(matches) == 0 {
		return nil, fault.Errorf(fault.NotFound, "session is not stored")
	}

	rows, err := s.conn.Select("sessions").Select(sessionFieldLabels...).Where(goqu.Or(matches...)).Executor().QueryContext(ctx)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading session: %w", err)
	}

	defer rows.Close()

	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, fault.Errorf(fault.Internal, "reading session: %w", err)
		}

		return nil, fault.Errorf(fault.NotFound, "session is not stored")
	}

	session, err := scanSession(rows)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading session: %w", err)
	}

	return session, nil
}

func (s *sessions) Update(ctx context.Context, session *models.Session) (*models.Session, error) {
	record := goqu.Record{
		"id":                    session.ID,
		"user_id":               session.UserID,
		"access_hash":           session.AccessHash,
		"access_expires_at":     session.AccessExpiresAt.Unix(),
		"refresh_hash":          session.RefreshHash,
		"previous_refresh_hash": session.PreviousRefreshHash,
		"expires_at":            session.ExpiresAt.Unix(),
	}
	_, err := s.conn.Insert("sessions").Rows(record).
		OnConflict(goqu.DoUpdate("id", goqu.Record{
			"user_id":               goqu.L("excluded.user_id"),
			"access_hash":           goqu.L("excluded.access_hash"),
			"access_expires_at":     goqu.L("excluded.access_expires_at"),
			"refresh_hash":          goqu.L("excluded.refresh_hash"),
			"previous_refresh_hash": goqu.L("excluded.previous_refresh_hash"),
			"expires_at":            goqu.L("excluded.expires_at"),
		})).
		Executor().ExecContext(ctx)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "saving session: %w", err)
	}

	return session, nil
}

func (s *sessions) Delete(ctx context.Context, input *DeleteSessionsInput) error {
	var matches []goqu.Expression
	if input.ID != nil {
		matches = append(matches, goqu.C("id").Eq(*input.ID))
	}

	if input.UserID != nil {
		matches = append(matches, goqu.C("user_id").Eq(*input.UserID))
	}

	if input.AccessHash != nil {
		matches = append(matches, goqu.C("access_hash").Eq(*input.AccessHash))
	}

	if input.RefreshHash != nil {
		matches = append(matches, goqu.C("refresh_hash").Eq(*input.RefreshHash))
	}

	if input.ExpiredBefore != nil {
		matches = append(matches, goqu.C("expires_at").Lt(input.ExpiredBefore.Unix()))
	}

	if len(matches) == 0 {
		return nil
	}

	if _, err := s.conn.Delete("sessions").Where(goqu.Or(matches...)).Executor().ExecContext(ctx); err != nil {
		return fault.Errorf(fault.Internal, "deleting sessions: %w", err)
	}

	return nil
}

// scanSession reads the session in the current row of rows, which holds the sessionFieldLabels columns.
func scanSession(rows *sql.Rows) (*models.Session, error) {
	var session models.Session
	var accessExpires, expires int64
	if err := rows.Scan(&session.ID, &session.UserID, &session.AccessHash, &accessExpires, &session.RefreshHash, &session.PreviousRefreshHash, &expires); err != nil {
		return nil, err
	}

	session.AccessExpiresAt = time.Unix(accessExpires, 0).UTC()
	session.ExpiresAt = time.Unix(expires, 0).UTC()

	return &session, nil
}
