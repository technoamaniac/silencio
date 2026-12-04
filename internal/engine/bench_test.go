package engine

import (
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/transform"
)

// BenchmarkDecide times what the proxy asks of the engine for each request, as rulesets grow; rules come from the real parser so their patterns are realistic.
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

		e := New(rs.Rules, nil, slog.New(slog.DiscardHandler))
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
					e.ActionFor(b.Context(), req)
					e.IsRewritable(req)
				}
			})
		}
	}
}
