package recorder

import (
	"log/slog"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
)

// BenchmarkRecord times counting events from many devices at once, for DNS lookups and for blocked requests, which are counted by host, device and rule too.
func BenchmarkRecord(b *testing.B) {
	for _, bm := range []struct {
		name  string
		event activity.Event
	}{
		{name: "dns", event: activity.Event{Kind: activity.KindDNS, Host: "example.com", Action: activity.DNSForwarded}},
		{name: "blocked", event: activity.Event{Kind: activity.KindHTTP, Host: "ads.example.com", Action: activity.HTTPBlocked, Rule: "||ads.example.com^", Ruleset: "Example"}},
	} {
		b.Run(bm.name, func(b *testing.B) {
			r := New(nil, slog.New(slog.DiscardHandler))
			now := time.Now()
			var next atomic.Uint32
			b.RunParallel(func(pb *testing.PB) {
				event := bm.event
				event.Time, event.Client.IP = now, netip.AddrFrom4([4]byte{192, 168, 1, byte(next.Add(1))})
				for pb.Next() {
					r.Record(event)
				}
			})
		})
	}
}
