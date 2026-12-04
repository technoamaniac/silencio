package devices

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

var (
	phone  = netip.MustParseAddr("10.0.0.23")
	laptop = netip.MustParseAddr("10.0.0.24")
)

// newService returns a Service on a new database that holds the phone, seen an hour after the laptop.
func newService(t *testing.T) Service {
	t.Helper()

	conn, err := db.New(t.Context(), filepath.Join(t.TempDir(), "silencio.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() })

	seen := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	earlier := seen.Add(-time.Hour)
	if _, err := conn.Devices.Update(t.Context(), []*models.Device{{IP: laptop, LastSeen: &earlier}, {IP: phone, Hostname: "phone.lan", LastSeen: &seen}}); err != nil {
		t.Fatal(err)
	}

	return New(conn)
}

func adminContext(t *testing.T) context.Context {
	t.Helper()

	return auth.WithCaller(t.Context(), auth.NewUserCaller(models.User{Username: "admin", Admin: true}))
}

func TestGetDevices(t *testing.T) {
	svc := newService(t)

	if _, err := svc.GetDevices(t.Context()); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("GetDevices without a caller = %v, want an unauthorized error", err)
	}

	list, err := svc.GetDevices(adminContext(t))
	if err != nil || len(list) != 2 || list[0].IP != phone || list[1].IP != laptop || list[0].Hostname != "phone.lan" || list[1].Hostname != "" {
		t.Errorf("GetDevices() as admin = %+v, %v, want the phone named phone.lan, then the unnamed laptop", list, err)
	}
}

func TestDelete(t *testing.T) {
	svc := newService(t)
	admin := adminContext(t)

	if err := svc.Delete(t.Context(), phone); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("Delete without a caller = %v, want an unauthorized error", err)
	}

	if err := svc.Delete(admin, phone); err != nil {
		t.Fatal(err)
	}

	if list, err := svc.GetDevices(admin); err != nil || len(list) != 1 || list[0].IP != laptop {
		t.Errorf("GetDevices() after Delete = %+v, %v, want only the laptop", list, err)
	}

	if err := svc.Delete(admin, phone); fault.KindOf(err) != fault.NotFound {
		t.Errorf("Delete of a device that is not stored = %v, want a not found error", err)
	}
}
