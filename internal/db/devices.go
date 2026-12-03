package db

import (
	"context"
	"database/sql"
	"net/netip"
	"slices"
	"time"

	"github.com/doug-martin/goqu/v9"

	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

// deviceFieldLabels are the columns scanDevice reads, in order.
var deviceFieldLabels = []any{"ip", "last_seen"}

// DevicesOrder is how GetDevices sorts what it returns.
type DevicesOrder int

// The orders GetDevices can return devices in.
const (
	DevicesByIP       DevicesOrder = iota // Lowest address first.
	DevicesByLastSeen                     // Most recently seen first, then by address.
)

// GetDevicesInput says which devices to read: those at one of IPs if it is not empty, in Order.
type GetDevicesInput struct {
	IPs   []string
	Order DevicesOrder
}

// Devices is the queries on the devices silencio has seen.
type Devices interface {
	// GetDevices returns the devices that match input.
	GetDevices(ctx context.Context, input *GetDevicesInput) ([]*models.Device, error)

	// Update stores each device, replacing the one at its address if there is one, in one transaction, and returns them.
	Update(ctx context.Context, devices []*models.Device) ([]*models.Device, error)

	// Delete forgets the device at ip, or returns a fault.NotFound error if it is not stored.
	Delete(ctx context.Context, ip netip.Addr) error
}

type devices struct {
	conn *Conn
}

// NewDevices returns the Devices that run on conn.
func NewDevices(conn *Conn) Devices {
	return &devices{conn: conn}
}

func (d *devices) GetDevices(ctx context.Context, input *GetDevicesInput) ([]*models.Device, error) {
	query := d.conn.Select("devices").Select(deviceFieldLabels...)
	if len(input.IPs) > 0 {
		query = query.Where(goqu.C("ip").In(input.IPs))
	}

	switch input.Order {
	case DevicesByLastSeen:
		query = query.Order(goqu.C("last_seen").Desc(), goqu.C("ip").Asc())
	default:
		query = query.Order(goqu.C("ip").Asc())
	}

	rows, err := query.Executor().QueryContext(ctx)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading devices: %w", err)
	}

	defer rows.Close()

	devices := []*models.Device{}
	for rows.Next() {
		device, err := scanDevice(rows)
		if err != nil {
			return nil, fault.Errorf(fault.Internal, "reading devices: %w", err)
		}

		devices = append(devices, device)
	}

	if err := rows.Err(); err != nil {
		return nil, fault.Errorf(fault.Internal, "reading devices: %w", err)
	}

	return devices, nil
}

func (d *devices) Update(ctx context.Context, devices []*models.Device) ([]*models.Device, error) {
	tx, err := d.conn.Begin(ctx)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "saving devices: %w", err)
	}

	defer tx.Rollback()

	for chunk := range slices.Chunk(devices, maxRows) {
		records := make([]goqu.Record, len(chunk))
		for i, device := range chunk {
			records[i] = goqu.Record{"ip": device.IP.String(), "last_seen": timestamp64(device.LastSeen)}
		}

		_, err := tx.Insert("devices").Rows(records).
			OnConflict(goqu.DoUpdate("ip", goqu.Record{"last_seen": goqu.L("excluded.last_seen")})).
			Executor().ExecContext(ctx)
		if err != nil {
			return nil, fault.Errorf(fault.Internal, "saving devices: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fault.Errorf(fault.Internal, "saving devices: %w", err)
	}

	return devices, nil
}

func (d *devices) Delete(ctx context.Context, ip netip.Addr) error {
	result, err := d.conn.Delete("devices").Where(goqu.C("ip").Eq(ip.String())).Executor().ExecContext(ctx)
	if err != nil {
		return fault.Errorf(fault.Internal, "deleting device: %w", err)
	}

	if n, err := result.RowsAffected(); err != nil {
		return fault.Errorf(fault.Internal, "deleting device: %w", err)
	} else if n == 0 {
		return fault.Errorf(fault.NotFound, "%s is not stored", ip)
	}

	return nil
}

// scanDevice reads the device in the current row of rows, which holds the deviceFieldLabels columns.
func scanDevice(rows *sql.Rows) (*models.Device, error) {
	var ip string
	var lastSeen int64
	if err := rows.Scan(&ip, &lastSeen); err != nil {
		return nil, err
	}

	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, err
	}

	device := &models.Device{IP: addr}
	if lastSeen != 0 {
		seen := time.Unix(lastSeen, 0).UTC()
		device.LastSeen = &seen
	}

	return device, nil
}
