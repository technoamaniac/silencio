package limiter

import (
	"net"
	"net/netip"
	"testing"
)

func TestConns(t *testing.T) {
	made := 0
	c := NewConns(3, 2, func() int { made++; return made })
	phone, phoneMapped := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("::ffff:192.0.2.1")
	laptop, tv := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2") // One /64, as on a home network.
	hold := func(client netip.Addr) (net.Conn, bool) {
		t.Helper()
		conn, other := net.Pipe()
		t.Cleanup(func() { other.Close() })
		held, ok := c.Hold(conn)
		if !ok {
			return nil, false
		}

		if !held.Claim(client) {
			held.Close()

			return nil, false
		}

		return held, true
	}

	first, ok1 := hold(phone)
	second, ok2 := hold(phoneMapped)
	if _, ok3 := hold(phone); !ok1 || !ok2 || ok3 {
		t.Errorf("Hold from the phone three times = %v, %v, %v, want two held, as the most one client holds", ok1, ok2, ok3)
	}

	if _, ok := hold(laptop); !ok {
		t.Error("Hold(laptop) = false, want it held as another client")
	}

	if _, ok := hold(tv); ok {
		t.Error("Hold(tv) with three held in all = true, want false")
	}

	phoneValue, phoneHolds := c.Value(phone)
	laptopValue, laptopHolds := c.Value(laptop)
	if _, tvHolds := c.Value(tv); !phoneHolds || !laptopHolds || phoneValue == laptopValue || tvHolds {
		t.Errorf("Value(phone, laptop, tv) = (%d, %v), (%d, %v), held %v, want a value each for those holding a connection", phoneValue, phoneHolds, laptopValue, laptopHolds, tvHolds)
	}

	first.Close()
	first.Close() // A second close gives nothing back.
	if _, ok := hold(tv); !ok {
		t.Error("Hold(tv) once the phone closed one = false, want true")
	}

	if _, ok := hold(tv); ok {
		t.Error("Hold(tv) with three held in all again = true, want false, as closing twice gives back one place")
	}

	second.Close()
	if _, holds := c.Value(phone); holds {
		t.Error("Value(phone) once it holds no connection = true, want it forgotten")
	}

	conn, other := net.Pipe()
	defer other.Close()
	unclaimed, ok := c.Hold(conn) // Counted in all before its client is known, as a connection still sending a PROXY header is.
	if !ok {
		t.Fatal("Hold with two held in all = false, want true")
	}

	if _, ok := hold(tv); ok {
		t.Error("Hold(tv) with an unclaimed connection making three in all = true, want false")
	}

	unclaimed.Close()
	if _, ok := hold(tv); !ok {
		t.Error("Hold(tv) once the unclaimed connection closed = false, want its place back")
	}
}
