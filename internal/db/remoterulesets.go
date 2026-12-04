package db

import (
	"context"
	"database/sql"
	"time"

	"github.com/doug-martin/goqu/v9"

	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

// remoteRulesetFieldLabels are the columns scanRemoteRuleset reads, in order.
var remoteRulesetFieldLabels = []any{"url", "key", "etag", "last_modified", "last_checked", "last_changed", "bytes", "error"}

// RemoteRulesets is the queries on the rulesets downloaded from URLs.
type RemoteRulesets interface {
	// GetRemoteRulesets returns every remote ruleset, ordered by URL.
	GetRemoteRulesets(ctx context.Context) ([]*models.RemoteRuleset, error)

	// Update stores each remote ruleset, replacing the one with its URL if there is one, in one transaction, and returns them.
	Update(ctx context.Context, remoteRulesets []*models.RemoteRuleset) ([]*models.RemoteRuleset, error)

	// Delete forgets the remote ruleset at url, or returns a fault.NotFound error if it is not stored.
	Delete(ctx context.Context, url string) error
}

type remoteRulesets struct {
	conn *Conn
}

// NewRemoteRulesets returns the RemoteRulesets that run on conn.
func NewRemoteRulesets(conn *Conn) RemoteRulesets {
	return &remoteRulesets{conn: conn}
}

func (r *remoteRulesets) GetRemoteRulesets(ctx context.Context) ([]*models.RemoteRuleset, error) {
	rows, err := r.conn.Select("remote_rulesets").Select(remoteRulesetFieldLabels...).Order(goqu.C("url").Asc()).Executor().QueryContext(ctx)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading remote rulesets: %w", err)
	}

	list, err := collect(rows, scanRemoteRuleset)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading remote rulesets: %w", err)
	}

	return list, nil
}

func (r *remoteRulesets) Update(ctx context.Context, remoteRulesets []*models.RemoteRuleset) ([]*models.RemoteRuleset, error) {
	for _, remote := range remoteRulesets {
		if err := remote.Validate(); err != nil {
			return nil, err
		}
	}

	tx, err := r.conn.Begin(ctx)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "saving remote rulesets: %w", err)
	}

	defer tx.Rollback()

	for _, remote := range remoteRulesets {
		_, err := tx.Insert("remote_rulesets").Rows(goqu.Record{
			"url":           remote.URL,
			"key":           remote.Key,
			"etag":          remote.ETag,
			"last_modified": remote.LastModified,
			"last_checked":  timestamp64(remote.LastChecked),
			"last_changed":  timestamp64(remote.LastChanged),
			"bytes":         remote.Bytes,
			"error":         remote.Error,
		}).OnConflict(goqu.DoUpdate("url", goqu.Record{
			"key":           goqu.L("excluded.key"),
			"etag":          goqu.L("excluded.etag"),
			"last_modified": goqu.L("excluded.last_modified"),
			"last_checked":  goqu.L("excluded.last_checked"),
			"last_changed":  goqu.L("excluded.last_changed"),
			"bytes":         goqu.L("excluded.bytes"),
			"error":         goqu.L("excluded.error"),
		})).Executor().ExecContext(ctx)
		if err != nil {
			return nil, fault.Errorf(fault.Internal, "saving remote rulesets: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fault.Errorf(fault.Internal, "saving remote rulesets: %w", err)
	}

	return remoteRulesets, nil
}

func (r *remoteRulesets) Delete(ctx context.Context, url string) error {
	result, err := r.conn.Delete("remote_rulesets").Where(goqu.C("url").Eq(url)).Executor().ExecContext(ctx)
	if err != nil {
		return fault.Errorf(fault.Internal, "deleting remote ruleset: %w", err)
	}

	if n, err := result.RowsAffected(); err != nil {
		return fault.Errorf(fault.Internal, "deleting remote ruleset: %w", err)
	} else if n == 0 {
		return fault.Errorf(fault.NotFound, "remote ruleset is not stored")
	}

	return nil
}

// scanRemoteRuleset reads the remote ruleset in the current row of rows, which holds the remoteRulesetFieldLabels columns.
func scanRemoteRuleset(rows *sql.Rows) (*models.RemoteRuleset, error) {
	var remote models.RemoteRuleset
	var checked, changed int64
	if err := rows.Scan(&remote.URL, &remote.Key, &remote.ETag, &remote.LastModified, &checked, &changed, &remote.Bytes, &remote.Error); err != nil {
		return nil, err
	}

	if checked != 0 {
		t := time.Unix(checked, 0).UTC()
		remote.LastChecked = &t
	}

	if changed != 0 {
		t := time.Unix(changed, 0).UTC()
		remote.LastChanged = &t
	}

	return &remote, nil
}
