package db

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"time"

	"github.com/doug-martin/goqu/v9"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

// bypassFieldLabels are the columns scanBypass reads, in order.
var bypassFieldLabels = []any{"kind", "device_ip", "ends_at"}

// DeleteBypassesInput says which bypasses to drop: those of Kind, the one for DeviceIP, and those that ended by EndedBy; a field left nil selects none.
type DeleteBypassesInput struct {
	Kind     *models.BypassKind
	DeviceIP *netip.Addr
	EndedBy  *time.Time
}

// Bypasses is the queries on the bypasses the admin set.
type Bypasses interface {
	// GetBypasses returns every bypass stored, ended or not, the one for every device first.
	GetBypasses(ctx context.Context) ([]*models.Bypass, error)

	// Create stores the bypass and returns it, or a fault.Conflict error if its device already has one and a fault.NotFound error if no device is stored at its address.
	Create(ctx context.Context, bypass *models.Bypass) (*models.Bypass, error)

	// Delete drops every bypass that matches input, and none if it is empty.
	Delete(ctx context.Context, input *DeleteBypassesInput) error
}

type bypasses struct {
	conn *Conn
}

// NewBypasses returns the Bypasses that run on conn.
func NewBypasses(conn *Conn) Bypasses {
	return &bypasses{conn: conn}
}

func (b *bypasses) GetBypasses(ctx context.Context) ([]*models.Bypass, error) {
	rows, err := b.conn.Select("bypasses").Select(bypassFieldLabels...).Order(goqu.C("device_ip").Asc().NullsFirst()).Executor().QueryContext(ctx)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading bypasses: %w", err)
	}

	list, err := collect(rows, scanBypass)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading bypasses: %w", err)
	}

	return list, nil
}

func (b *bypasses) Create(ctx context.Context, bypass *models.Bypass) (*models.Bypass, error) {
	record := goqu.Record{"kind": bypass.Kind, "device_ip": nil, "ends_at": timestamp64(bypass.EndsAt)}
	if bypass.Kind == models.BypassOneDevice {
		record["device_ip"] = bypass.DeviceIP.String()
	}

	if _, err := b.conn.Insert("bypasses").Rows(record).Executor().ExecContext(ctx); err != nil {
		if sqliteErr, ok := errors.AsType[*sqlite.Error](err); ok {
			switch sqliteErr.Code() {
			case sqlite3.SQLITE_CONSTRAINT_UNIQUE:
				return nil, fault.Errorf(fault.Conflict, "%s is already bypassing silencio", nameOf(bypass))
			case sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
				return nil, fault.Errorf(fault.NotFound, "no device is stored at %s", bypass.DeviceIP)
			}
		}

		return nil, fault.Errorf(fault.Internal, "saving bypass: %w", err)
	}

	return bypass, nil
}

func (b *bypasses) Delete(ctx context.Context, input *DeleteBypassesInput) error {
	var matches []goqu.Expression
	if input.Kind != nil {
		matches = append(matches, goqu.C("kind").Eq(*input.Kind))
	}

	if input.DeviceIP != nil {
		matches = append(matches, goqu.C("device_ip").Eq(input.DeviceIP.String()))
	}

	// A bypass that lasts until the admin ends it is stored as ending at 0, which never comes.
	if input.EndedBy != nil {
		matches = append(matches, goqu.And(goqu.C("ends_at").Gt(0), goqu.C("ends_at").Lte(input.EndedBy.Unix())))
	}

	if len(matches) == 0 {
		return nil
	}

	if _, err := b.conn.Delete("bypasses").Where(goqu.Or(matches...)).Executor().ExecContext(ctx); err != nil {
		return fault.Errorf(fault.Internal, "deleting bypasses: %w", err)
	}

	return nil
}

// scanBypass reads the bypass in the current row of rows, which holds the bypassFieldLabels columns.
func scanBypass(rows *sql.Rows) (*models.Bypass, error) {
	var ip sql.NullString
	var endsAt int64
	bypass := &models.Bypass{}
	if err := rows.Scan(&bypass.Kind, &ip, &endsAt); err != nil {
		return nil, err
	}

	if ip.Valid {
		addr, err := netip.ParseAddr(ip.String)
		if err != nil {
			return nil, err
		}

		bypass.DeviceIP = addr
	}

	if endsAt != 0 {
		ends := time.Unix(endsAt, 0).UTC()
		bypass.EndsAt = &ends
	}

	return bypass, nil
}

// nameOf names the device bypass is for in errors.
func nameOf(bypass *models.Bypass) string {
	if bypass.Kind == models.BypassEveryDevice {
		return "every device"
	}

	return bypass.DeviceIP.String()
}
