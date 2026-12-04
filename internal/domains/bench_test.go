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
