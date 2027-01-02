package dnsserver

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/miekg/dns"

	"github.com/technoamaniac/silencio/internal/activity"
)

// BenchmarkAnswer times one lookup over UDP, with asking the upstream directly as the baseline silencio adds to.
func BenchmarkAnswer(b *testing.B) {
	upstream := startUpstream(b, 1).addr
	addr := serveConfig(b, &Config{Upstream: []netip.AddrPort{upstream}, Recorder: activity.New(nil), Rules: testRules})
	benchmarks := []struct {
		name   string
		server string
		qname  string
		unique bool // Ask a new name each time, so no answer comes from the cache.
	}{
		{name: "intercepted", server: addr, qname: "www.example.com."},
		{name: "denied", server: addr, qname: "denied.example.com."},
		{name: "redirected to an address", server: addr, qname: "pinned.example.net."},
		{name: "redirected to a name", server: addr, qname: "moved.example.net."},
		{name: "forwarded", server: addr, qname: "example.net.", unique: true},
		{name: "cached", server: addr, qname: "example.net."},
		{name: "upstream directly", server: upstream.String(), qname: "example.net."},
	}
	for _, bm := range benchmarks {
		b.Run(bm.name, func(b *testing.B) {
			client := &dns.Client{}
			conn, err := client.Dial(bm.server)
			if err != nil {
				b.Fatal(err)
			}

			defer conn.Close()

			query := new(dns.Msg).SetQuestion(bm.qname, dns.TypeA)
			for i := 0; b.Loop(); i++ {
				if bm.unique {
					query.SetQuestion(fmt.Sprintf("n%d.%s", i, bm.qname), dns.TypeA)
				}

				if _, _, err := client.ExchangeWithConn(query, conn); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
