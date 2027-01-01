// Package db is the only code that talks to silencio's SQLite database: Client holds the connection and its methods are the only way in.
package db

import (
	"context"
	"database/sql"
	"net/url"
	"time"

	"github.com/doug-martin/goqu/v9"
	_ "github.com/doug-martin/goqu/v9/dialect/sqlite3" // The SQL dialect goqu builds queries in.
	_ "modernc.org/sqlite"                             // The driver, pure Go so the binary needs no C toolchain.

	"github.com/technoamaniac/silencio/internal/fault"
)

// maxRows is how many rows one insert carries, so its parameters stay far below SQLite's limit.
const maxRows = 500

// Client is the open database, with a field for each entity's queries; it is safe for concurrent use and lives as long as the server.
type Client struct {
	Devices        Devices
	Metrics        Metrics
	RemoteRulesets RemoteRulesets
	Sessions       Sessions
	Bypasses       Bypasses
	Users          Users

	conn *Conn
	sql  *sql.DB // Nil on the Client InTx passes to its function.
}

// New opens the database at path, creating it if needed, and applies any migrations it hasn't had yet.
func New(ctx context.Context, path string) (*Client, error) {
	query := url.Values{"_pragma": {"busy_timeout(5000)", "foreign_keys(1)", "journal_mode(WAL)", "synchronous(NORMAL)"}}
	conn, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Opaque: path, RawQuery: query.Encode()}).String())
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "opening %s: %w", path, err)
	}

	// One connection serialises every query, so writers never see "database is locked".
	conn.SetMaxOpenConns(1)

	if err := migrate(ctx, conn); err != nil {
		conn.Close()

		return nil, fault.Errorf(fault.Internal, "preparing %s: %w", path, err)
	}

	queries := goqu.New("sqlite3", conn)

	return withConn(&Conn{b: queries, db: queries}, conn), nil
}

// InTx calls fn with a Client whose every operation is in one transaction; it commits if fn returns nil and undoes everything if not.
func (c *Client) InTx(ctx context.Context, fn func(tx *Client) error) error {
	if c.sql == nil {
		return fn(c) // Already in a transaction.
	}

	tx, err := c.conn.Begin(ctx)
	if err != nil {
		return fault.Errorf(fault.Internal, "starting a transaction: %w", err)
	}

	defer tx.Rollback()

	if err := fn(withConn(tx.Conn, nil)); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fault.Errorf(fault.Internal, "committing a transaction: %w", err)
	}

	return nil
}

// Close closes the database.
func (c *Client) Close() error {
	if c.sql == nil {
		return nil
	}

	return c.sql.Close()
}

func withConn(conn *Conn, db *sql.DB) *Client {
	return &Client{Devices: NewDevices(conn), Metrics: NewMetrics(conn), RemoteRulesets: NewRemoteRulesets(conn), Sessions: NewSessions(conn), Bypasses: NewBypasses(conn), Users: NewUsers(conn), conn: conn, sql: db}
}

// timestamp64 is t in Unix seconds, or 0 for nil.
func timestamp64(t *time.Time) int64 {
	if t == nil || t.IsZero() {
		return 0
	}

	return t.Unix()
}

// collect reads every row with scan and closes rows, as pgx's CollectRows does; it returns an empty slice, never nil, when there are none.
func collect[T any](rows *sql.Rows, scan func(*sql.Rows) (T, error)) ([]T, error) {
	defer rows.Close()

	list := []T{}
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return nil, err
		}

		list = append(list, item)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	return list, nil
}
