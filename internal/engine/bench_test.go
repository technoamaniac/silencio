package engine

import (
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/transform"
)

// BenchmarkDecide times the one decision the proxy asks of the engine for each request, as rulesets grow; rules come from the real parser so their patterns are realistic.
func BenchmarkDecide(b *testing.B) {
	for _, hosts := range []int{10, 100, 1000, 10000} {
		var list strings.Builder
		for i := range hosts {
			fmt.Fprintf(&list, "||ads%d.example.com^\n||api%d.example.org/v1/track^$method=post\n", i, i)
		}

		rs, err := ruleset.NewLoader(transform.NewRegistry()).Load("bench", strings.NewReader(list.String()))
		if err != nil {
			b.Fatal(err)
		}

		e := New(rs.Rules, nil, nil, slog.New(slog.DiscardHandler))
		requests := []struct {
			name string
			url  string
		}{
			{name: "allowed", url: "https://api0.example.org/v1/feed?page=2&session=abcdef0123456789"},
			{name: "blocked by last rule", url: fmt.Sprintf("https://ads%d.example.com/banner.js", hosts-1)},
		}
		for _, r := range requests {
			req := httptest.NewRequest("GET", r.url, nil)
			b.Run(fmt.Sprintf("rules=%d/%s", len(rs.Rules), r.name), func(b *testing.B) {
				for b.Loop() {
					e.Decide(b.Context(), req)
				}
			})
		}
	}
}

// BenchmarkBlocksHost times the check every DNS query now makes, from all cores at once, with no host list as the baseline and with a million listed names.
func BenchmarkBlocksHost(b *testing.B) {
	var list strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&list, "||ads%d.example.com^\n@@||ads%d.example.com/ok\n", i, i)
	}

	rs, err := ruleset.NewLoader(transform.NewRegistry()).Load("bench", strings.NewReader(list.String()))
	if err != nil {
		b.Fatal(err)
	}

	hosts := domains.NewBlocklistBuilder()
	listed := hosts.NewList()
	for i := range 1_000_000 {
		hosts.Add(listed, fmt.Sprintf("tracker%d.example.net", i), domains.BlockSubdomains)
	}

	hostList := hosts.Build()
	for _, bm := range []struct {
		name     string
		hostList *domains.Blocklist
		host     string
	}{
		{name: "no host list/unlisted", host: "www.example.org"},
		{name: "1M listed/unlisted", hostList: hostList, host: "www.example.org"},
		{name: "1M listed/listed", hostList: hostList, host: "cdn.tracker42.example.net"},
	} {
		e := New(rs.Rules, bm.hostList, nil, slog.New(slog.DiscardHandler))
		b.Run(bm.name, func(b *testing.B) {
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					e.BlocksHost(bm.host)
				}
			})
		})
	}
}
