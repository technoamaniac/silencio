package limiter

import (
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
