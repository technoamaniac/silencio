package roster

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// BenchmarkRecord times what the roster does for every event, naming its device and noting it was seen, from many devices at once.
func BenchmarkRecord(b *testing.B) {
	r := New(nil, nil)
	var next atomic.Uint32
	b.RunParallel(func(pb *testing.PB) {
		event := seenFrom(netip.AddrFrom4([4]byte{192, 168, 1, byte(next.Add(1))}), time.Now())
		for pb.Next() {
			r.Name(event.Client.IP)
			r.Record(event)
		}
	})
}
