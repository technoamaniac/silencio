// Package db opens silencio's SQLite database and brings its schema up to date; the packages that keep state run their own queries on it.
package db

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"net/url"
	"strconv"
	"strings"

	_ "modernc.org/sqlite" // The driver, pure Go so the binary needs no C toolchain.
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Open opens the database at path, creating it if needed, and applies any migrations it hasn't had yet.
// Migrations are the files in migrations/ named NNN_description.sql, applied in order; the number reached is kept in the database's user_version.
func Open(ctx context.Context, path string) (*sql.DB, error) {
	query := url.Values{"_pragma": {"busy_timeout(5000)", "journal_mode(WAL)", "synchronous(NORMAL)"}}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Opaque: path, RawQuery: query.Encode()}).String())
	if err != nil {
		return nil, err
	}

	// One connection serialises every query, so writers never see "database is locked".
	db.SetMaxOpenConns(1)

	if err := migrate(ctx, db); err != nil {
		db.Close()

		return nil, fmt.Errorf("preparing %s: %w", path, err)
	}

	return db, nil
}

func migrate(ctx context.Context, db *sql.DB) error {
	var current int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
		return err
	}

	files, err := fs.ReadDir(migrationFiles, "migrations")
	if err != nil {
		return err
	}

	for _, file := range files {
		number, _, _ := strings.Cut(file.Name(), "_")
		version, err := strconv.Atoi(number)
		if err != nil {
			return fmt.Errorf("migration %s: name must start with a number", file.Name())
		}

		if version <= current {
			continue
		}

		script, err := migrationFiles.ReadFile("migrations/" + file.Name())
		if err != nil {
			return err
		}

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, string(script)); err != nil {
			tx.Rollback()

			return fmt.Errorf("migration %s: %w", file.Name(), err)
		}

		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", version)); err != nil {
			tx.Rollback()

			return err
		}

		if err := tx.Commit(); err != nil {
			return err
		}
	}

	return nil
}
