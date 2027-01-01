package limiter

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
)

// BenchmarkAllow times the check every DNS query and connection makes, from many clients at once, with a limiter that allows everything as the baseline.
func BenchmarkAllow(b *testing.B) {
	for _, bm := range []struct {
		name string
		rate float64
	}{
		{name: "limited", rate: 1e9},
		{name: "unlimited", rate: 0},
	} {
		b.Run(bm.name, func(b *testing.B) {
			l := New(&Config{Rate: bm.rate, Burst: 1e9})
			var next atomic.Uint32
			b.RunParallel(func(pb *testing.PB) {
				client := netip.AddrFrom4([4]byte{192, 168, 1, byte(next.Add(1))})
				for pb.Next() {
					l.Allow(client)
				}
			})
		})
	}
}

// BenchmarkConnsHold times counting a connection in and out, as every proxy and DNS-over-TCP connection is, from all cores at once, with a client each and with one client on every core, whose stripe they all share.
func BenchmarkConnsHold(b *testing.B) {
	for _, bm := range []struct {
		name      string
		oneClient bool
	}{
		{name: "a client each"},
		{name: "one client", oneClient: true},
	} {
		b.Run(bm.name, func(b *testing.B) {
			c := NewConns[struct{}](1<<30, 1<<30, nil)
			var next atomic.Uint32
			b.RunParallel(func(pb *testing.PB) {
				client := netip.AddrFrom4([4]byte{192, 168, 1, byte(next.Add(1))})
				if bm.oneClient {
					client = netip.AddrFrom4([4]byte{192, 168, 1, 1})
				}

				for pb.Next() {
					held, _ := c.Hold(nopConn{})
					held.Claim(client)
					held.Close()
				}
			})
		})
	}
}

// nopConn is a connection whose Close does nothing, so only the counting is timed.
type nopConn struct{ net.Conn }

func (nopConn) Close() error { return nil }
