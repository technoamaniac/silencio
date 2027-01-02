package engine

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/limits"
	"github.com/technoamaniac/silencio/internal/rule"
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

// BenchmarkBlocksHost times the check every DNS query makes, from all cores at once, with no host list as the baseline, with a million listed names, and with a rule naming a device, so every check also asks the device's hostname.
func BenchmarkBlocksHost(b *testing.B) {
	var list strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&list, "||ads%d.example.com^\n@@||ads%d.example.com/ok\n", i, i)
	}

	rs, err := ruleset.NewLoader(transform.NewRegistry()).Load("bench", strings.NewReader(list.String()))
	if err != nil {
		b.Fatal(err)
	}

	named, err := ruleset.NewLoader(transform.NewRegistry()).Load("bench", strings.NewReader(list.String()+"||kids.example.com^$client=alice-phone\n"))
	if err != nil {
		b.Fatal(err)
	}

	hosts := domains.NewBlocklistBuilder()
	hosts.StartList()
	for i := range 1_000_000 {
		hosts.Add(fmt.Sprintf("tracker%d.example.net", i), domains.BlockSubdomains)
	}

	hostList := hosts.Build()
	names := hostnames{netip.MustParseAddr("192.0.2.7"): "Alice-Phone.lan."}
	for _, bm := range []struct {
		name     string
		rules    []rule.Rule
		hostList *domains.Blocklist
		host     string
	}{
		{name: "no host list/unlisted", rules: rs.Rules, host: "www.example.org"},
		{name: "1M listed/unlisted", rules: rs.Rules, hostList: hostList, host: "www.example.org"},
		{name: "1M listed/listed", rules: rs.Rules, hostList: hostList, host: "cdn.tracker42.example.net"},
		{name: "naming devices/unlisted", rules: named.Rules, hostList: hostList, host: "www.example.org"},
		{name: "naming devices/blocked for this one", rules: named.Rules, hostList: hostList, host: "kids.example.com"},
	} {
		e := New(bm.rules, bm.hostList, names, slog.New(slog.DiscardHandler))
		b.Run(bm.name, func(b *testing.B) {
			b.RunParallel(func(pb *testing.PB) {
				client := netip.MustParseAddr("192.0.2.7")
				for pb.Next() {
					e.BlocksHost(bm.host, client)
				}
			})
		})
	}
}

// BenchmarkRedirectsHost times the other check every DNS query makes, from all cores at once, with no redirects as the baseline, with a thousand, and with one naming a device, so every check also asks the device's hostname.
func BenchmarkRedirectsHost(b *testing.B) {
	var list strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&list, "||search%d.example.com^$dnsrewrite=safe%d.example.com\n||pinned%d.example.net^$dnsrewrite=192.0.2.1\n", i, i, i)
	}

	load := func(text string) []rule.Rule {
		rs, err := ruleset.NewLoader(transform.NewRegistry()).Load("bench", strings.NewReader(text))
		if err != nil {
			b.Fatal(err)
		}

		return rs.Rules
	}

	names := hostnames{netip.MustParseAddr("192.0.2.7"): "Alice-Phone.lan."}
	for _, bm := range []struct {
		name  string
		rules []rule.Rule
		host  string
	}{
		{name: "none/unredirected", rules: load("||ads.example.com^\n"), host: "www.example.org"},
		{name: "1000/unredirected", rules: load(list.String()), host: "www.example.org"},
		{name: "1000/to a name", rules: load(list.String()), host: "www.search42.example.com"},
		{name: "1000/to an address", rules: load(list.String()), host: "pinned42.example.net"},
		{name: "naming devices/unredirected", rules: load(list.String() + "||kids.example.com^$dnsrewrite=192.0.2.1,client=alice-phone\n"), host: "www.example.org"},
	} {
		e := New(bm.rules, nil, names, slog.New(slog.DiscardHandler))
		b.Run(bm.name, func(b *testing.B) {
			b.RunParallel(func(pb *testing.PB) {
				client := netip.MustParseAddr("192.0.2.7")
				for pb.Next() {
					e.RedirectsHost(bm.host, client)
				}
			})
		})
	}
}

// BenchmarkRewriteResponse times rewriting a 64 KiB body, plain and gzipped, from all cores at once, as every rewrite counts what it buffers in its client's Budget and the one they all share.
func BenchmarkRewriteResponse(b *testing.B) {
	plain := bytes.Repeat([]byte("hello "), 64<<10/6)
	var gzipped bytes.Buffer
	zw := gzip.NewWriter(&gzipped)
	_, _ = zw.Write(plain)
	_ = zw.Close()

	e := newEngine(newRule(`/x`, rule.Rewrite, uppercase{}))
	whole := NewBudget(limits.RewriteBuffers, nil)
	for _, bm := range []struct {
		name     string
		encoding string
		body     []byte
	}{
		{name: "plain", body: plain},
		{name: "gzip", encoding: "gzip", body: gzipped.Bytes()},
	} {
		b.Run(bm.name, func(b *testing.B) {
			b.SetBytes(int64(len(plain)))
			b.RunParallel(func(pb *testing.PB) {
				req := httptest.NewRequest("GET", "https://example.com/x", nil)
				decision := e.Decide(b.Context(), req)
				budget := NewBudget(limits.RewriteBuffersPerClient, whole)
				for pb.Next() {
					resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Encoding": {bm.encoding}}, Body: io.NopCloser(bytes.NewReader(bm.body))}
					decision.RewriteResponse(b.Context(), req, resp, budget)
					resp.Body.Close()
				}
			})
		})
	}
}
