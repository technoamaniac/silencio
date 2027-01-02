package engine

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/iprange"
	"github.com/technoamaniac/silencio/internal/limits"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/transform"
)

type uppercase struct{ err error }

func (u uppercase) Apply(_ context.Context, _ *http.Request, body []byte) (rule.Result, error) {
	if u.err != nil {
		return rule.Result{}, u.err
	}

	return rule.Result{Body: bytes.ToUpper(body), Removed: 1}, nil
}

type appendSuffix struct{}

func (appendSuffix) Apply(_ context.Context, _ *http.Request, body []byte) (rule.Result, error) {
	return rule.Result{Body: append(bytes.Clone(body), '!'), Removed: 1}, nil
}

// unchanged is a transform that never finds anything to remove.
type unchanged struct{}

func (unchanged) Apply(context.Context, *http.Request, []byte) (rule.Result, error) {
	return rule.Result{}, nil
}

// newRule returns a rule whose URL pattern is the regular expression urlPattern.
func newRule(urlPattern string, action rule.Action, transform rule.Transform) rule.Rule {
	return rule.Rule{Text: urlPattern, Match: rule.Match{URL: regexp.MustCompile(urlPattern)}, Action: action, Transform: transform}
}

// hostnames is a Namer with fixed answers, as the roster gives them: mixed case and with a trailing dot.
type hostnames map[netip.Addr]string

func (h hostnames) Name(ip netip.Addr) string { return h[ip] }

func newEngine(rules ...rule.Rule) *Engine {
	names := hostnames{netip.MustParseAddr("192.0.2.7"): "Alice-Phone.lan."}

	return New(rules, nil, names, slog.New(slog.DiscardHandler))
}

func TestDecide(t *testing.T) {
	byName := newRule(`example\.com/kids/`, rule.Abort, nil)
	byName.Match.Clients = rule.ClientSet{Names: []string{"alice-phone"}}
	byRange := newRule(`example\.com/lan/`, rule.Abort, nil)
	byRange.Match.NotClients = rule.ClientSet{Ranges: iprange.Set{netip.MustParsePrefix("192.0.2.0/29")}}
	redirect := newRule(`example\.com/moved/`, rule.Redirect, nil)
	redirect.DNSRewrite = &rule.DNSRewrite{Name: "elsewhere.example.net"}
	redirectsOff := newRule(`example\.com/ads/dns`, rule.Allow, nil)
	redirectsOff.DNSRewrite = &rule.DNSRewrite{}
	e := newEngine(
		newRule(`example\.com/ads/`, rule.Abort, nil),
		newRule(`example\.com/ads/required`, rule.Allow, nil),
		newRule(`example\.com/beacon`, rule.Block, nil),
		byName,
		byRange,
		redirect,
		redirectsOff,
	)
	tests := []struct {
		name string
		url  string
		from string // The client's address, "192.0.2.1:1234" when empty.
		want rule.Action
		rule string // The deciding rule's pattern, empty when none matched.
	}{
		{name: "rule for a hostname, client with it", url: "https://example.com/kids/x", from: "192.0.2.7:5000", want: rule.Abort, rule: `example\.com/kids/`},
		{name: "rule for a hostname, other client", url: "https://example.com/kids/x", from: "192.0.2.8:5000", want: rule.Allow},
		{name: "rule for a hostname, client without one", url: "https://example.com/kids/x", want: rule.Allow},
		{name: "rule for all but a range, client outside", url: "https://example.com/lan/x", from: "198.51.100.9:5000", want: rule.Abort, rule: `example\.com/lan/`},
		{name: "rule for all but a range, client inside", url: "https://example.com/lan/x", from: "192.0.2.7:5000", want: rule.Allow},
		{name: "blocking rule", url: "https://example.com/ads/x", want: rule.Abort, rule: `example\.com/ads/`},
		{name: "exception wins regardless of order", url: "https://example.com/ads/required.js", want: rule.Allow, rule: `example\.com/ads/required`},
		{name: "empty response", url: "https://example.com/beacon", want: rule.Block, rule: `example\.com/beacon`},
		{name: "no rule", url: "https://example.com/video", want: rule.Allow},
		{name: "a redirect, which acts at DNS alone", url: "https://example.com/moved/x", want: rule.Allow},
		{name: "a redirect's exception, which lifts no block", url: "https://example.com/ads/dns", want: rule.Abort, rule: `example\.com/ads/`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			if tt.from != "" {
				req.RemoteAddr = tt.from
			}

			d := e.Decide(t.Context(), req)
			if d.Action != tt.want {
				t.Errorf("Decide(%s) = %s, want %s", tt.url, d.Action, tt.want)
			}

			if (d.Rule == nil) != (tt.rule == "") || d.Rule != nil && d.Rule.Text != tt.rule {
				t.Errorf("Decide(%s) rule = %v, want %q", tt.url, d.Rule, tt.rule)
			}
		})
	}
}

func TestDecideUsesHostHeaderOfServerRequests(t *testing.T) {
	e := newEngine(newRule(`^https://api\.example\.com/v1/item$`, rule.Abort, nil))
	req := httptest.NewRequest("GET", "/v1/item", nil)
	req.Host = "API.example.com:443"

	if got := e.Decide(t.Context(), req).Action; got != rule.Abort {
		t.Errorf("Decide(Host: API.example.com:443, /v1/item) = %s, want %s", got, rule.Abort)
	}
}

func TestRewriteResponse(t *testing.T) {
	tests := []struct {
		name         string
		rules        []rule.Rule
		encoding     string
		wantBody     string
		wantEncoding string
		wantRuns     []int // What each rule that ran removed, in order, with -1 for one that failed.
		budget       int64 // Bytes this client's responses being rewritten may hold, limits.RewriteBuffersPerClient if 0.
		whole        int64 // Bytes every client's may hold, limits.RewriteBuffers if 0.
	}{
		{name: "gzip decoded and rewritten", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, uppercase{})}, encoding: "gzip", wantBody: "HELLO", wantRuns: []int{1}},
		{name: "plain rewritten", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, uppercase{})}, wantBody: "HELLO", wantRuns: []int{1}},
		{name: "matching rules apply in order", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, uppercase{}), newRule(`/x`, rule.Rewrite, appendSuffix{})}, wantBody: "HELLO!", wantRuns: []int{1, 1}},
		{name: "a rule that removes nothing still ran", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, unchanged{}), newRule(`/x`, rule.Rewrite, uppercase{})}, wantBody: "HELLO", wantRuns: []int{0, 1}},
		{name: "nothing removed keeps the original", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, unchanged{})}, encoding: "gzip", wantBody: "hello", wantEncoding: "gzip", wantRuns: []int{0}},
		{name: "any failure keeps the original", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, uppercase{}), newRule(`/x`, rule.Rewrite, uppercase{err: errors.New("boom")})}, encoding: "gzip", wantBody: "hello", wantEncoding: "gzip", wantRuns: []int{0, -1}},
		{name: "unsupported encoding keeps the original", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, uppercase{})}, encoding: "br", wantBody: "hello", wantEncoding: "br"},
		{name: "no room to buffer keeps the original", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, uppercase{})}, budget: 4, wantBody: "hello"},
		{name: "no room left by other clients keeps the original", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, uppercase{})}, whole: 4, wantBody: "hello"},
		{name: "no room to decode keeps the original", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, uppercase{})}, encoding: "gzip", budget: 32, wantBody: "hello", wantEncoding: "gzip"}, // Room for the 30 bytes gzip makes of hello, not the 5 decoded too.
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEngine(tt.rules...)
			resp := newResponse(t, "hello", tt.encoding)

			req := httptest.NewRequest("GET", "https://example.com/x", nil)
			whole := NewBudget(cmp.Or(tt.whole, limits.RewriteBuffers), nil)
			budget := NewBudget(cmp.Or(tt.budget, limits.RewriteBuffersPerClient), whole)
			rewrite := e.Decide(t.Context(), req).RewriteResponse(t.Context(), req, resp, budget)

			if got := resp.Header.Get("Content-Encoding"); got != tt.wantEncoding {
				t.Errorf("Content-Encoding = %q, want %q", got, tt.wantEncoding)
			}

			if got := decodedBody(t, resp); got != tt.wantBody {
				t.Errorf("body = %q, want %q", got, tt.wantBody)
			}

			resp.Body.Close()
			if used, wholeUsed := budget.used.Load(), whole.used.Load(); used != 0 || wholeUsed != 0 {
				t.Errorf("budgets hold %d and %d bytes once the body is closed, want 0", used, wholeUsed)
			}

			var runs []int
			for _, run := range rewrite.Runs {
				if run.Failed {
					runs = append(runs, -1)
				} else {
					runs = append(runs, run.Removed)
				}
			}

			if !slices.Equal(runs, tt.wantRuns) {
				t.Errorf("RewriteResponse ran rules that removed %v, want %v", runs, tt.wantRuns)
			}
		})
	}
}

// newResponse returns a 200 response whose body is gzip-compressed when encoding is "gzip" and sent as-is otherwise.
func newResponse(t *testing.T, body, encoding string) *http.Response {
	t.Helper()
	raw := []byte(body)
	if encoding == "gzip" {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(raw); err != nil {
			t.Fatal(err)
		}

		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}

		raw = buf.Bytes()
	}

	header := http.Header{}
	if encoding != "" {
		header.Set("Content-Encoding", encoding)
	}

	return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(bytes.NewReader(raw))}
}

// decodedBody reads resp's body as a client would, undoing gzip if the response still declares it.
func decodedBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	var r io.Reader = resp.Body
	if resp.Header.Get("Content-Encoding") == "gzip" {
		gz, err := gzip.NewReader(r)
		if err != nil {
			t.Fatal(err)
		}

		r = gz
	}

	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

func TestNamesClients(t *testing.T) {
	byName := newRule("a", rule.Abort, nil)
	byName.Match.Clients = rule.ClientSet{Names: []string{"phone"}}
	exceptName := newRule("b", rule.Abort, nil)
	exceptName.Match.NotClients = rule.ClientSet{Names: []string{"phone"}}
	byRange := newRule("c", rule.Abort, nil)
	byRange.Match.Clients = rule.ClientSet{Ranges: iprange.Set{netip.MustParsePrefix("192.0.2.0/24")}}
	tests := []struct {
		name  string
		rules []rule.Rule
		want  bool
	}{
		{name: "no rules", want: false},
		{name: "rule for a range", rules: []rule.Rule{byRange}, want: false},
		{name: "rule for a hostname", rules: []rule.Rule{byRange, byName}, want: true},
		{name: "rule for all but a hostname", rules: []rule.Rule{exceptName}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := namesClients(tt.rules); got != tt.want {
				t.Errorf("namesClients(%s) = %t, want %t", tt.name, got, tt.want)
			}
		})
	}
}

func TestRuleIndexAgreesWithScanningEveryRule(t *testing.T) {
	const list = `||example.com/a^
||www.example.com^$method=post
/a/b
||example.com
||www.example.com/a^
||example.org^
||cdn.example.org/a/b
||example.org/lan^$client=192.0.2.0/24|alice-phone
`
	rs, err := ruleset.NewLoader(transform.NewRegistry()).Load("test", strings.NewReader(list))
	if err != nil {
		t.Fatal(err)
	}

	var ix ruleIndex
	for _, r := range rs.Rules {
		ix.add(r)
	}

	urls := []string{
		"https://example.com/a",
		"https://www.example.com/a/b",
		"https://www.example.com/c",
		"https://example.community/x",
		"https://cdn.example.org/a/b",
		"https://other.example.net/a/b",
		"https://other.example.net/c",
	}
	clients := []rule.Client{{}, {Addr: netip.MustParseAddr("192.0.2.5")}, {Addr: netip.MustParseAddr("198.51.100.5"), Name: "alice-phone.lan"}}
	urls = append(urls, "https://example.org/lan")
	for _, method := range []string{"GET", "POST"} {
		for _, client := range clients {
			for _, url := range urls {
				req := httptest.NewRequest(method, url, nil)
				host, full := rule.RequestHost(req), rule.RequestURL(req)
				var want []string
				for _, r := range rs.Rules {
					if r.Match.IsMatch(method, full, client) {
						want = append(want, r.Text)
					}
				}

				var got []string
				for _, r := range ix.all(method, host, full, client) {
					got = append(got, r.Text)
				}

				if !slices.Equal(got, want) {
					t.Errorf("all(%s %s from %v) = %q, want %q", method, url, client, got, want)
				}

				first, ok := ix.first(method, host, full, client)
				if wantFirst := len(want) > 0; ok != wantFirst || ok && first.Text != want[0] {
					t.Errorf("first(%s %s from %v) = %q, %t, want the first of %q", method, url, client, first.Text, ok, want)
				}
			}
		}
	}
}

func TestBlocksHost(t *testing.T) {
	tests := []struct {
		name   string
		list   string
		hosts  string // A host list, as downloaded.
		host   string
		client string // The address asking, none if empty; 192.0.2.7 is named alice-phone.
		want   string // The rule returned, empty when none is.
	}{
		{name: "the host", list: "||ads.example.com^", host: "ads.example.com", want: "||ads.example.com^"},
		{name: "a subdomain", list: "||ads.example.com^", host: "x.ads.example.com", want: "||ads.example.com^"},
		{name: "written in capitals", list: "||ADS.example.com^", host: "ads.example.com", want: "||ADS.example.com^"},
		{name: "the parent domain", list: "||ads.example.com^", host: "example.com"},
		{name: "a longer name", list: "||ads.example.com^", host: "ads.example.community"},
		{name: "a path", list: "||ads.example.com/x^", host: "ads.example.com"},
		{name: "some methods", list: "||ads.example.com^$method=get", host: "ads.example.com"},
		{name: "some clients, for no device they name", list: "||ads.example.com^$client=192.0.2.1", host: "ads.example.com"},
		{name: "one device's rule, for that device", list: "||ads.example.com^$client=192.0.2.1", host: "ads.example.com", client: "192.0.2.1", want: "||ads.example.com^$client=192.0.2.1"},
		{name: "one device's rule, for another", list: "||ads.example.com^$client=192.0.2.1", host: "ads.example.com", client: "192.0.2.2"},
		{name: "a device's rule by hostname", list: "||ads.example.com^$client=alice-phone", host: "x.ads.example.com", client: "192.0.2.7", want: "||ads.example.com^$client=alice-phone"},
		{name: "a rule for all but one device, for another", list: "||ads.example.com^$client=~192.0.2.1", host: "ads.example.com", client: "192.0.2.2", want: "||ads.example.com^$client=~192.0.2.1"},
		{name: "a rule for all but one device, for that device", list: "||ads.example.com^$client=~192.0.2.1", host: "ads.example.com", client: "192.0.2.1"},
		{name: "an earlier rule for another device", list: "||example.com^$client=192.0.2.1\n||ads.example.com^", host: "ads.example.com", client: "192.0.2.2", want: "||ads.example.com^"},
		{name: "an earlier rule for this device", list: "||example.com^$client=192.0.2.1\n||ads.example.com^", host: "ads.example.com", client: "192.0.2.1", want: "||example.com^$client=192.0.2.1"},
		{name: "one device's exception, for that device", list: "||ads.example.com^\n@@||ads.example.com^$client=192.0.2.1", host: "ads.example.com", client: "192.0.2.1"},
		{name: "one device's exception keeps the host in the proxy for another", list: "||ads.example.com^\n@@||ads.example.com^$client=192.0.2.1", host: "ads.example.com", client: "192.0.2.2"},
		{name: "one device's path exception, for that device", list: "||ads.example.com^\n@@||ads.example.com/ok$client=192.0.2.1", host: "ads.example.com", client: "192.0.2.1"},
		{name: "one device's path exception keeps the host in the proxy for another", list: "||ads.example.com^\n@@||ads.example.com/ok$client=192.0.2.1", host: "ads.example.com", client: "192.0.2.2"},
		{name: "one device's exception, for another, on a listed host", list: "@@||ads.example.net^$client=192.0.2.1", hosts: "||ads.example.net^", host: "ads.example.net", client: "192.0.2.2", want: "||ads.example.net^"},
		{name: "an empty reply", list: "||ads.example.com^$redirect=nooptext", host: "ads.example.com"},
		{name: "the earliest rule", list: "||example.com^\n||ads.example.com^", host: "ads.example.com", want: "||example.com^"},
		{name: "an exception on the host", list: "||ads.example.com^\n@@||ads.example.com/ok", host: "ads.example.com"},
		{name: "an exception on a parent", list: "||ads.example.com^\n@@||example.com/ok", host: "ads.example.com"},
		{name: "an exception on a subdomain", list: "||example.com^\n@@||cdn.example.com^", host: "example.com", want: "||example.com^"},
		{name: "the subdomain with an exception", list: "||example.com^\n@@||cdn.example.com^", host: "cdn.example.com"},
		{name: "an empty reply on a path", list: "||ads.example.com^\n||example.com/x$redirect=nooptext", host: "ads.example.com"},
		{name: "an exception on no host", list: "||ads.example.com^\n@@/ok/", host: "ads.example.com", want: "||ads.example.com^"},
		{name: "an exception naming the host with a wildcard", list: "||ads.example.com^\n@@||ads.example.com*/ok", host: "ads.example.com"},
		{name: "an exception naming the host in a full address", list: "||ads.example.com^\n@@|https://ads.example.com/ok", host: "x.ads.example.com"},
		{name: "an exception naming the host without a separator", list: "||ads.example.com^\n@@||ads.example.com$method=get", host: "ads.example.com"},
		{name: "an exception naming another host", list: "||ads.example.com^\n@@|https://cdn.example.net/ok", host: "ads.example.com", want: "||ads.example.com^"},
		{name: "a hosts line", hosts: "0.0.0.0 ads.example.net", host: "ads.example.net", want: "ads.example.net"},
		{name: "a subdomain of a hosts line", hosts: "0.0.0.0 ads.example.net", host: "x.ads.example.net"},
		{name: "a subdomain of a listed domain", hosts: "||ads.example.net^", host: "x.ads.example.net", want: "||ads.example.net^"},
		{name: "a rule before a host list", list: "||example.com^", hosts: "||ads.example.com^", host: "ads.example.com", want: "||example.com^"},
		{name: "a rule's exception on a listed host", list: "@@||ads.example.net^", hosts: "0.0.0.0 ads.example.net", host: "ads.example.net"},
		{name: "a rule's exception on a listed host's parent", list: "@@||example.net^", hosts: "||ads.example.net^", host: "x.ads.example.net"},
		{name: "a rule's exception on a path of a listed host", list: "@@||ads.example.net/ok", hosts: "0.0.0.0 ads.example.net", host: "ads.example.net", want: "ads.example.net"},
		{name: "a rule's exception on a path of a listed host's parent", list: "@@||example.net/ok", hosts: "||ads.example.net^", host: "ads.example.net", want: "||ads.example.net^"},
		{name: "a rule's exception for one device on a listed host", list: "@@||ads.example.net^$client=192.0.2.1", hosts: "0.0.0.0 ads.example.net", host: "ads.example.net", client: "192.0.2.2", want: "ads.example.net"},
		{name: "a rule's exception for one device on a listed host, for that device", list: "@@||ads.example.net^$client=192.0.2.1", hosts: "0.0.0.0 ads.example.net", host: "ads.example.net", client: "192.0.2.1"},
		{name: "an empty reply on a path of a listed host's parent", list: "||example.net/x$redirect=nooptext", hosts: "||ads.example.net^", host: "ads.example.net", want: "||ads.example.net^"},
		{name: "a host list's exception on a rule", list: "||ads.example.com^", hosts: "@@||example.com^", host: "ads.example.com"},
		{name: "a host list's exception on its own entry", hosts: "||example.net^\n@@||ok.example.net^", host: "a.ok.example.net"},
		{name: "a redirect", list: "||ads.example.com^$dnsrewrite=192.0.2.1", host: "ads.example.com"},
		{name: "a redirect's exception", list: "||ads.example.com^\n@@||ads.example.com^$dnsrewrite", host: "ads.example.com", want: "||ads.example.com^"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs, err := ruleset.NewLoader(transform.NewRegistry()).Load("test", strings.NewReader(tt.list))
			if err != nil {
				t.Fatal(err)
			}

			hosts := domains.NewBlocklistBuilder()
			hosts.StartList()
			if _, err := ruleset.LoadHostList("hosts", strings.NewReader(tt.hosts), hosts.Add); err != nil {
				t.Fatal(err)
			}

			var client netip.Addr
			if tt.client != "" {
				client = netip.MustParseAddr(tt.client)
			}

			names := hostnames{netip.MustParseAddr("192.0.2.7"): "Alice-Phone.lan."}
			got, ok := New(rs.Rules, hosts.Build(), names, slog.New(slog.DiscardHandler)).BlocksHost(tt.host, client)
			if got.Text != tt.want || ok != (tt.want != "") {
				t.Errorf("BlocksHost(%q, %s) = %q, %t, want %q", tt.host, client, got.Text, ok, tt.want)
			}
		})
	}
}

func TestRedirectsHost(t *testing.T) {
	tests := []struct {
		name   string
		list   string
		host   string
		client string   // The address asking, none if empty; 192.0.2.7 is named alice-phone.
		want   []string // The rules returned, in order.
	}{
		{name: "the host", list: "||search.example.com^$dnsrewrite=safe.example.net", host: "search.example.com", want: []string{"||search.example.com^$dnsrewrite=safe.example.net"}},
		{name: "a subdomain", list: "||search.example.com^$dnsrewrite=safe.example.net", host: "www.search.example.com", want: []string{"||search.example.com^$dnsrewrite=safe.example.net"}},
		{name: "the parent domain", list: "||search.example.com^$dnsrewrite=safe.example.net", host: "example.com"},
		{name: "its own target", list: "||example.com^$dnsrewrite=safe.example.com", host: "safe.example.com"},
		{name: "a subdomain of its own target", list: "||example.com^$dnsrewrite=safe.example.com", host: "x.safe.example.com"},
		{name: "a name ending in its target", list: "||example.com^$dnsrewrite=safe.example.com", host: "unsafe.example.com", want: []string{"||example.com^$dnsrewrite=safe.example.com"}},
		{name: "a name before addresses", list: "||example.com^$dnsrewrite=192.0.2.1\n||example.com^$dnsrewrite=safe.example.net", host: "example.com", want: []string{"||example.com^$dnsrewrite=safe.example.net"}},
		{name: "every address, in ruleset order", list: "||www.example.com^$dnsrewrite=2001:db8::1\n||example.com^$dnsrewrite=192.0.2.1", host: "www.example.com", want: []string{"||www.example.com^$dnsrewrite=2001:db8::1", "||example.com^$dnsrewrite=192.0.2.1"}},
		{name: "the earliest name", list: "||example.com^$dnsrewrite=a.example.net\n||www.example.com^$dnsrewrite=b.example.net", host: "www.example.com", want: []string{"||example.com^$dnsrewrite=a.example.net"}},
		{name: "one device's redirect, for that device", list: "||example.com^$dnsrewrite=192.0.2.1,client=192.0.2.2", host: "example.com", client: "192.0.2.2", want: []string{"||example.com^$dnsrewrite=192.0.2.1,client=192.0.2.2"}},
		{name: "one device's redirect, for another", list: "||example.com^$dnsrewrite=192.0.2.1,client=192.0.2.2", host: "example.com", client: "192.0.2.3"},
		{name: "a device's redirect by hostname", list: "||example.com^$dnsrewrite=192.0.2.1,client=alice-phone", host: "example.com", client: "192.0.2.7", want: []string{"||example.com^$dnsrewrite=192.0.2.1,client=alice-phone"}},
		{name: "an exception", list: "||example.com^$dnsrewrite=192.0.2.1\n@@||example.com^$dnsrewrite", host: "example.com"},
		{name: "an exception on a parent", list: "||www.example.com^$dnsrewrite=192.0.2.1\n@@||example.com^$dnsrewrite", host: "www.example.com"},
		{name: "an exception on a subdomain", list: "||example.com^$dnsrewrite=192.0.2.1\n@@||www.example.com^$dnsrewrite", host: "example.com", want: []string{"||example.com^$dnsrewrite=192.0.2.1"}},
		{name: "one device's exception, for that device", list: "||example.com^$dnsrewrite=192.0.2.1\n@@||example.com^$dnsrewrite,client=192.0.2.2", host: "example.com", client: "192.0.2.2"},
		{name: "one device's exception, for another", list: "||example.com^$dnsrewrite=192.0.2.1\n@@||example.com^$dnsrewrite,client=192.0.2.2", host: "example.com", client: "192.0.2.3", want: []string{"||example.com^$dnsrewrite=192.0.2.1"}},
		{name: "an exception that lifts blocks", list: "||example.com^$dnsrewrite=192.0.2.1\n@@||example.com^", host: "example.com", want: []string{"||example.com^$dnsrewrite=192.0.2.1"}},
		{name: "a block", list: "||example.com^", host: "example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs, err := ruleset.NewLoader(transform.NewRegistry()).Load("test", strings.NewReader(tt.list))
			if err != nil {
				t.Fatal(err)
			}

			var client netip.Addr
			if tt.client != "" {
				client = netip.MustParseAddr(tt.client)
			}

			names := hostnames{netip.MustParseAddr("192.0.2.7"): "Alice-Phone.lan."}
			var got []string
			for _, r := range New(rs.Rules, nil, names, slog.New(slog.DiscardHandler)).RedirectsHost(tt.host, client) {
				got = append(got, r.Text)
			}

			if !slices.Equal(got, tt.want) {
				t.Errorf("RedirectsHost(%q, %s) = %q, want %q", tt.host, client, got, tt.want)
			}
		})
	}
}
