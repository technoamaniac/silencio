package bypasser

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// BenchmarkIsBypassed times what every intercepted lookup and connection asks, from many devices at once, with no bypass and with one for another device.
func BenchmarkIsBypassed(b *testing.B) {
	for _, bm := range []struct {
		name     string
		bypassed bool
	}{{"none", false}, {"another device", true}} {
		b.Run(bm.name, func(b *testing.B) {
			s := newBypasser(b, newDB(b), time.Now())
			s.now = time.Now
			if bm.bypassed {
				if _, err := s.SetBypass(b.Context(), phone, time.Hour); err != nil {
					b.Fatal(err)
				}
			}

			var next atomic.Uint32
			b.RunParallel(func(pb *testing.PB) {
				client := netip.AddrFrom4([4]byte{192, 168, 1, byte(next.Add(1))})
				for pb.Next() {
					s.IsBypassed(client)
				}
			})
		})
	}
}
