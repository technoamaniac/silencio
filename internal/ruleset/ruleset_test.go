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
	const list = `[Adblock Plus 2.0]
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

	if want := []rule.Action{rule.Abort, rule.Block, rule.Allow, rule.Allow, rule.Rewrite, rule.Abort}; !slices.Equal(actions, want) {
		t.Errorf("actions = %v, want %v", actions, want)
	}

	if want := []int{5, 6, 7, 8, 9, 10}; !slices.Equal(lines, want) {
		t.Errorf("lines = %v, want %v, counting the header, comments and blank lines", lines, want)
	}

	if want := []bool{false, false, false, true, false, false}; !slices.Equal(hostOnly, want) {
		t.Errorf("HostOnly = %v, want %v, only for ||bank.example.org^", hostOnly, want)
	}

	rewrite := rs.Rules[4]
	if ft, ok := rewrite.Transform.(fakeTransform); !ok || ft.value != "a,b" {
		t.Errorf("transform = %#v, want value with the escaped comma unescaped", rewrite.Transform)
	}

	if !slices.Equal(rewrite.Match.Methods, []string{"POST", "PUT"}) || rewrite.Host != "api.example.com" {
		t.Errorf("rewrite rule = %+v", rewrite)
	}

	if got, want := rs.Domains.List(), []string{"example.com"}; !slices.Equal(got, want) {
		t.Errorf("Domains = %v, want %v, without the exception's bank.example.org", got, want)
	}

	var skippedLines []int
	for _, s := range rs.Skipped {
		skippedLines = append(skippedLines, s.Line)
	}

	if want := []int{11, 12}; !slices.Equal(skippedLines, want) {
		t.Errorf("skipped lines = %v, want %v", skippedLines, want)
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
		"example.com##.banner":               "cosmetic",
		"/ads[0-9]/":                         "regular expression",
		"||example.com^$third-party":         "$third-party",
		"||example.com^$redirect=noopjs":     "$redirect",
		"@@||example.com^$test-edit=x":       "exceptions",
		"*$method=get":                       "every request",
		"||example.com^$method=get|~post":    "mixes",
		"||example.com^$client=a-phone|~b":   "mixes",
		"@@||example.com^$redirect=nooptext": "exceptions",
		"||co.uk^":                           "public suffix",
		"||CO.UK/ads/$redirect=nooptext":     "public suffix",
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

func TestUntrustedSkipsBodyEdits(t *testing.T) {
	const text = "||example.com/a$test-edit=x\n||example.com/b^\n"
	loader := testLoader()

	rs, err := loader.Untrusted().Load("remote", strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}

	if len(rs.Rules) != 1 || rs.Rules[0].Action != rule.Abort || len(rs.Skipped) != 1 || !strings.Contains(rs.Skipped[0].Reason, "trusted") {
		t.Errorf("Untrusted().Load() = rules %+v, skipped %+v, want the blocking rule kept and the body edit skipped", rs.Rules, rs.Skipped)
	}

	if rs, err := loader.Load("local", strings.NewReader(text)); err != nil || len(rs.Rules) != 2 {
		t.Errorf("Load() after Untrusted() = %v, %v, want both rules, the loader itself still trusted", rs, err)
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
	} {
		t.Run(line, func(t *testing.T) {
			if _, err := testLoader().Load("test", strings.NewReader(line)); err == nil {
				t.Errorf("Load(%q) succeeded, want an error", line)
			}
		})
	}
}
