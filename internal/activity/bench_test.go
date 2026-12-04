package activity

import (
	"net/netip"
	"sync"
	"testing"
)

// BenchmarkRecord times recording events from many goroutines at once while three live feeds are open.
func BenchmarkRecord(b *testing.B) {
	l := New(nil)
	var wg sync.WaitGroup
	for range 3 {
		stream := l.Subscribe(b.Context(), 0)
		wg.Go(func() {
			for range stream {
			}
		})
	}

	b.Cleanup(wg.Wait)

	event := Event{Kind: KindDNS, Host: "example.com", Action: DNSForwarded, Client: Client{IP: netip.MustParseAddr("192.168.1.2")}}
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			l.Record(event)
		}
	})
}
