package domains

import (
	"fmt"
	"testing"
)

// BenchmarkContains times the check every DNS query and TLS connection makes, against 10,000 intercepted domains.
func BenchmarkContains(b *testing.B) {
	var names []string
	for i := range 10000 {
		names = append(names, fmt.Sprintf("host%d.example.com", i))
	}

	s := NewSet(names)
	for _, name := range []string{"a.b.c.host42.example.com", "www.example.net", "WWW.Example.NET."} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				s.IsIntercepted(name)
			}
		})
	}
}

// BenchmarkBlocklistFind times the check every DNS query makes, against a million listed names, as large lists hold.
func BenchmarkBlocklistFind(b *testing.B) {
	builder := NewBlocklistBuilder()
	list := builder.NewList()
	for i := range 1_000_000 {
		builder.Add(list, fmt.Sprintf("ads%d.tracker%d.example.com", i, i%1000), BlockSubdomains)
	}

	blocklist := builder.Build()
	for _, name := range []string{"www.ads42.tracker42.example.com", "a.b.c.www.example.net"} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				blocklist.Find(name)
			}
		})
	}
}
