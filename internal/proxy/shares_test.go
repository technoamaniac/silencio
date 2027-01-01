package proxy

import (
	"net/netip"
	"testing"

	"github.com/technoamaniac/silencio/internal/engine"
)

func TestShares(t *testing.T) {
	whole := engine.NewBudget(100, nil)
	s := newShares(2, 10, whole)
	phone, phoneMapped := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("::ffff:192.0.2.1")
	laptop, tv := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2") // One /64, as on a home network.
	for i, addr := range []netip.Addr{phone, phoneMapped, phone} {
		if got, want := s.acquire(addr), i < 2; got != want {
			t.Errorf("acquire(%s) %d = %v, want %v", addr, i+1, got, want)
		}
	}

	for _, addr := range []netip.Addr{laptop, laptop, tv} {
		if !s.acquire(addr) {
			t.Errorf("acquire(%s) from a device in the laptop's IPv6 /64 = false, want each device its own share", addr)
		}
	}

	if s.budgetOf(phone) == whole || s.budgetOf(phone) == s.budgetOf(laptop) {
		t.Error("budgetOf gives clients holding connections the whole budget or the same share, want a share each")
	}

	s.release(phone)
	if !s.acquire(phone) {
		t.Error("acquire(phone) after a release = false, want true")
	}

	s.release(phone)
	s.release(phone)
	if s.budgetOf(phone) != whole {
		t.Error("budgetOf(phone) once it holds no connection is a share, want the whole budget, as the phone is forgotten")
	}
}
