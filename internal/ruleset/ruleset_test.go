package ruleset

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/transform"
)

// fakeTransform records the modifier value it was built with.
type fakeTransform struct{ value string }

func (fakeTransform) Apply(context.Context, *http.Request, []byte) (rule.Result, error) {
	return rule.Result{}, nil
}

func testLoader() *Loader {
	reg := transform.NewRegistry()
	reg.Register("test-edit", func(value string) (rule.Transform, error) {
		if value == "" {
			return nil, errors.New("value required")
		}

		return fakeTransform{value: value}, nil
	})

	return NewLoader(reg)
}

func loadLine(t *testing.T, line string) *Ruleset {
	t.Helper()
	rs, err := testLoader().Load("test", strings.NewReader(line))
	if err != nil {
		t.Fatalf("Load(%q): %v", line, err)
	}

	return rs
}

func TestLoad(t *testing.T) {
	const list = `[Adblock 2.0]
! Title: Example list
! A comment.

||example.com/ads^
||example.com/beacon^$redirect=nooptext
@@||example.com/ads/required.js
@@||bank.example.org^
||api.example.com/v1/feed^$method=post|put,test-edit=a\,b
/banner/*
example.com##.ad
||example.com^$third-party
||search.example.net^$dnsrewrite=Safe.Example.NET.
||tracker.example.net^$dnsrewrite=::ffff:192.0.2.1,client=kids-tablet
@@||search.example.net^$dnsrewrite
`
	rs, err := testLoader().Load("fallback", strings.NewReader(list))
	if err != nil {
		t.Fatal(err)
	}

	if rs.Name != "Example list" {
		t.Errorf("Name = %q, want the ! Title", rs.Name)
	}

	var actions []rule.Action
	var lines []int
	var hostOnly []bool
	for _, r := range rs.Rules {
		actions, lines, hostOnly = append(actions, r.Action), append(lines, r.Line), append(hostOnly, r.HostOnly)
		if r.Ruleset != "Example list" {
			t.Errorf("rule %q has Ruleset %q", r.Text, r.Ruleset)
		}
	}

	if want := []rule.Action{rule.Abort, rule.Block, rule.Allow, rule.Allow, rule.Rewrite, rule.Abort, rule.Redirect, rule.Redirect, rule.Allow}; !slices.Equal(actions, want) {
		t.Errorf("actions = %v, want %v", actions, want)
	}

	if want := []int{5, 6, 7, 8, 9, 10, 13, 14, 15}; !slices.Equal(lines, want) {
		t.Errorf("lines = %v, want %v, counting the header, comments and blank lines", lines, want)
	}

	if want := []bool{false, false, false, true, false, false, true, true, true}; !slices.Equal(hostOnly, want) {
		t.Errorf("HostOnly = %v, want %v, only for ||bank.example.org^ and the $dnsrewrite rules", hostOnly, want)
	}

	for i, want := range map[int]rule.DNSRewrite{6: {Name: "safe.example.net"}, 7: {Addr: netip.MustParseAddr("192.0.2.1")}, 8: {}} {
		if got := rs.Rules[i].DNSRewrite; got == nil || *got != want {
			t.Errorf("rule %q DNSRewrite = %+v, want %+v", rs.Rules[i].Text, got, want)
		}
	}

	rewrite := rs.Rules[4]
	if ft, ok := rewrite.Transform.(fakeTransform); !ok || ft.value != "a,b" {
		t.Errorf("transform = %#v, want value with the escaped comma unescaped", rewrite.Transform)
	}

	if !slices.Equal(rewrite.Match.Methods, []string{"POST", "PUT"}) || rewrite.Host != "api.example.com" {
		t.Errorf("rewrite rule = %+v", rewrite)
	}

	if got, want := rs.Domains.List(), []string{"example.com"}; !slices.Equal(got, want) {
		t.Errorf("Domains = %v, want %v, without the exception's bank.example.org or the redirected hosts", got, want)
	}

	var skippedLines []int
	for _, s := range rs.Skipped {
		skippedLines = append(skippedLines, s.Line)
	}

	if want := []int{11, 12}; !slices.Equal(skippedLines, want) {
		t.Errorf("skipped lines = %v, want %v", skippedLines, want)
	}

	// One Loader parses at most its maxRules rules, over every ruleset it loads.
	loader := testLoader()
	loader.maxRules = 11
	if _, err := loader.Load("first", strings.NewReader(list)); err != nil {
		t.Fatal(err)
	}

	if _, err := loader.Load("second", strings.NewReader("||a.example.com^\n||b.example.com^\n||c.example.com^\n")); err == nil || !strings.HasPrefix(err.Error(), "line 3:") {
		t.Errorf("Load() of a twelfth rule = %v, want an error on line 3", err)
	}
}

func TestRuleMatches(t *testing.T) {
	tests := []struct {
		rule   string
		method string
		client rule.Client // The zero Client, no address and no name, when empty.
		url    string
		want   bool
		host   string // Match.Host: set only when a separator ends the anchored host.
	}{
		{rule: "||example.com^", url: "https://example.com/", want: true, host: "example.com"},
		{rule: "||example.com^", url: "https://a.example.com/x", want: true, host: "example.com"},
		{rule: "||example.com^", url: "https://notexample.com/", want: false, host: "example.com"},
		{rule: "||example.com^", url: "https://example.com.evil.test/", want: false, host: "example.com"},
		{rule: "||example.com", url: "https://example.community/", want: true},
		{rule: "||example.com/ads^", url: "https://example.com/ads?x=1", want: true, host: "example.com"},
		{rule: "||example.com/ads^", url: "https://example.com/adsense", want: false, host: "example.com"},
		{rule: "||example.com/*.js", url: "https://example.com/x/y.js", want: true, host: "example.com"},
		{rule: "||EXAMPLE.com/Ads", url: "https://example.com/ads", want: true, host: "example.com"},
		{rule: "||example.*/ads", url: "https://example.net/ads", want: true},
		{rule: "/banner/*", url: "https://cdn.example.net/img/banner/1.png", want: true},
		{rule: "|https://example.com/a|", url: "https://example.com/a", want: true},
		{rule: "|https://example.com/a|", url: "https://example.com/ab", want: false},
		{rule: "||example.com^$method=post", method: "GET", url: "https://example.com/", want: false, host: "example.com"},
		{rule: "||example.com^$method=post", method: "POST", url: "https://example.com/", want: true, host: "example.com"},
		{rule: "||example.com^$method=~get", method: "GET", url: "https://example.com/", want: false, host: "example.com"},
		{rule: "||example.com^$client=192.0.2.0/24", client: rule.Client{Addr: netip.MustParseAddr("192.0.2.7")}, url: "https://example.com/", want: true, host: "example.com"},
		{rule: "||example.com^$client=192.0.2.0/24", client: rule.Client{Addr: netip.MustParseAddr("198.51.100.7")}, url: "https://example.com/", want: false, host: "example.com"},
		{rule: "||example.com^$client=192.0.2.7|2001:db8::1", client: rule.Client{Addr: netip.MustParseAddr("2001:db8::1")}, url: "https://example.com/", want: true, host: "example.com"},
		{rule: "||example.com^$client=~192.0.2.7", client: rule.Client{Addr: netip.MustParseAddr("192.0.2.7")}, url: "https://example.com/", want: false, host: "example.com"},
		{rule: "||example.com^$client=~192.0.2.7", client: rule.Client{Addr: netip.MustParseAddr("192.0.2.8")}, url: "https://example.com/", want: true, host: "example.com"},
		{rule: "||example.com^$client=Alice-Phone", client: rule.Client{Name: "alice-phone"}, url: "https://example.com/", want: true, host: "example.com"},
		{rule: "||example.com^$client=alice-phone", client: rule.Client{Name: "alice-phone.lan"}, url: "https://example.com/", want: true, host: "example.com"},
		{rule: "||example.com^$client=alice-phone", client: rule.Client{Name: "alice-phones.lan"}, url: "https://example.com/", want: false, host: "example.com"},
		{rule: "||example.com^$client=alice-phone", url: "https://example.com/", want: false, host: "example.com"},
		{rule: "||example.com^$client=~alice-phone", client: rule.Client{Name: "alice-phone.lan"}, url: "https://example.com/", want: false, host: "example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.rule+" "+tt.url, func(t *testing.T) {
			method := tt.method
			if method == "" {
				method = "GET"
			}

			match := loadLine(t, tt.rule).Rules[0].Match
			if got := match.IsMatch(method, tt.url, tt.client); got != tt.want {
				t.Errorf("%s Matches(%s, %s, %+v) = %v, want %v", tt.rule, method, tt.url, tt.client, got, tt.want)
			}

			if match.Host != tt.host {
				t.Errorf("%s Match.Host = %q, want %q", tt.rule, match.Host, tt.host)
			}
		})
	}
}

func TestLoadSkipsUnsupportedSyntax(t *testing.T) {
	tests := map[string]string{
		"example.com##.banner":                          "cosmetic",
		"/ads[0-9]/":                                    "regular expression",
		"||example.com^$third-party":                    "$third-party",
		"||example.com^$redirect=noopjs":                "$redirect",
		"@@||example.com^$test-edit=x":                  "exceptions",
		"*$method=get":                                  "every request",
		"||example.com^$method=get|~post":               "mixes",
		"||example.com^$client=a-phone|~b":              "mixes",
		"@@||example.com^$redirect=nooptext":            "exceptions",
		"||co.uk^":                                      "public suffix",
		"||CO.UK/ads/$redirect=nooptext":                "public suffix",
		"||co.uk^$dnsrewrite=192.0.2.1":                 "redirect every site",
		"||example.com^$dnsrewrite":                     "no answer",
		"||example.com^$dnsrewrite=nxdomain":            "only a name",
		"||example.com^$dnsrewrite=NOERROR;A;192.0.2.1": "only a name",
		"@@||example.com^$dnsrewrite=192.0.2.1":         "exceptions for one",
	}
	for line, reason := range tests {
		t.Run(line, func(t *testing.T) {
			rs := loadLine(t, line)
			if len(rs.Rules) != 0 || len(rs.Skipped) != 1 || !strings.Contains(rs.Skipped[0].Reason, reason) {
				t.Errorf("Load(%q) = rules %d, skipped %+v, want one skip mentioning %q", line, len(rs.Rules), rs.Skipped, reason)
			}
		})
	}
}

func TestLoadRejectsMisusedModifiers(t *testing.T) {
	for _, line := range []string{
		"/feed$test-edit=x",
		"||*.example.com/feed$test-edit=x",
		"||example.com^$test-edit=",
		"||example.com^$test-edit=a,test-edit=b",
		"||example.com^$test-edit=a,redirect=nooptext",
		"||example.com^$client=",
		"||example.com^$client=192.168.1.500",
		"||example.com^$client=phone|",
		"||example.com^$client=bad host",
		"||example.com^$client=alice..phone",
		"||example.com^$client=-phone",
		"||example.com^$client=.phone",
		"||example.com^$client=a-phone,client=b-phone",
		"||example.com/feed^$dnsrewrite=192.0.2.1",
		"example.com$dnsrewrite=192.0.2.1",
		"||example.com^$dnsrewrite=192.0.2.1,method=get",
		"||example.com^$dnsrewrite=192.0.2.1,redirect=nooptext",
		"||example.com^$dnsrewrite=192.0.2.1,test-edit=x",
		"||example.com^$dnsrewrite=a.example.net,dnsrewrite=b.example.net",
		"||example.com^$dnsrewrite=bad name",
		"||example.com^$dnsrewrite=fe80::1%eth0",
		"||example.com^$dnsrewrite=192.0.2",
		"||example.com^$dnsrewrite=localhost",
		"||example.com^$dnsrewrite=" + strings.Repeat("a", 64) + ".example.net",
		"||example.com^$dnsrewrite=" + strings.Repeat("a.", 126) + "example.net",
		"||example.com^$client=" + strings.Repeat("a", 64),
	} {
		t.Run(line, func(t *testing.T) {
			if _, err := testLoader().Load("test", strings.NewReader(line)); err == nil {
				t.Errorf("Load(%q) succeeded, want an error", line)
			}
		})
	}
}
