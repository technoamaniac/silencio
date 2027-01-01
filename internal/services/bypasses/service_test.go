package bypasses

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

var phone = netip.MustParseAddr("10.0.0.2")

// fakeBypasser keeps bypasses in a map and never ends them.
type fakeBypasser map[netip.Addr]time.Duration

func (f fakeBypasser) GetBypasses() []*models.Bypass {
	list := []*models.Bypass{}
	for ip := range f {
		list = append(list, &models.Bypass{Kind: models.BypassOneDevice, DeviceIP: ip})
	}

	return list
}

func (f fakeBypasser) SetBypass(_ context.Context, ip netip.Addr, d time.Duration) (*models.Bypass, error) {
	f[ip] = d

	return &models.Bypass{Kind: models.BypassOneDevice, DeviceIP: ip}, nil
}

func (f fakeBypasser) EndBypass(_ context.Context, ip netip.Addr) error {
	if _, ok := f[ip]; !ok {
		return fault.Errorf(fault.NotFound, "%s isn't bypassed", ip)
	}

	delete(f, ip)

	return nil
}

func adminContext(t *testing.T) context.Context {
	t.Helper()

	return auth.WithCaller(t.Context(), auth.NewUserCaller(models.User{Username: "admin", Admin: true}))
}

func TestGetBypasses(t *testing.T) {
	svc := New(fakeBypasser{phone: 0})

	if _, err := svc.GetBypasses(t.Context()); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("GetBypasses without a caller = %v, want an unauthorized error", err)
	}

	if list, err := svc.GetBypasses(adminContext(t)); err != nil || len(list) != 1 || list[0].DeviceIP != phone {
		t.Errorf("GetBypasses() as admin = %+v, %v, want the phone's", list, err)
	}
}

func TestSetBypass(t *testing.T) {
	bypasser := fakeBypasser{}
	svc := New(bypasser)

	if _, err := svc.SetBypass(t.Context(), phone, time.Hour); fault.KindOf(err) != fault.Unauthorized || len(bypasser) != 0 {
		t.Errorf("SetBypass without a caller = %v, bypassed %v, want an unauthorized error and nothing bypassed", err, bypasser)
	}

	if got, err := svc.SetBypass(adminContext(t), phone, time.Hour); err != nil || got.DeviceIP != phone || bypasser[phone] != time.Hour {
		t.Errorf("SetBypass(%v, 1h) as admin = %+v, %v, bypassed %v, want the phone bypassed for an hour", phone, got, err, bypasser)
	}
}

func TestEndBypass(t *testing.T) {
	bypasser := fakeBypasser{phone: 0}
	svc := New(bypasser)

	if err := svc.EndBypass(t.Context(), phone); fault.KindOf(err) != fault.Unauthorized || len(bypasser) != 1 {
		t.Errorf("EndBypass without a caller = %v, bypassed %v, want an unauthorized error and the phone still bypassed", err, bypasser)
	}

	if err := svc.EndBypass(adminContext(t), phone); err != nil || len(bypasser) != 0 {
		t.Errorf("EndBypass(%v) as admin = %v, bypassed %v, want the phone ended", phone, err, bypasser)
	}

	if err := svc.EndBypass(adminContext(t), phone); fault.KindOf(err) != fault.NotFound {
		t.Errorf("EndBypass of a device not bypassing = %v, want a not found error", err)
	}
}
