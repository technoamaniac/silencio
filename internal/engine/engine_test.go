package engine

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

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

// newRule returns a rule whose URL pattern is the regular expression urlPattern.
func newRule(urlPattern string, action rule.Action, transform rule.Transform) rule.Rule {
	return rule.Rule{Text: urlPattern, Match: rule.Match{URL: regexp.MustCompile(urlPattern)}, Action: action, Transform: transform}
}

func newEngine(rules ...rule.Rule) *Engine {
	return New(rules, slog.New(slog.DiscardHandler))
}

func TestActionFor(t *testing.T) {
	e := newEngine(
		newRule(`example\.com/ads/`, rule.Abort, nil),
		newRule(`example\.com/ads/required`, rule.Allow, nil),
		newRule(`example\.com/beacon`, rule.Block, nil),
	)
	tests := []struct {
		name string
		url  string
		want rule.Action
		rule string // The deciding rule's pattern, empty when none matched.
	}{
		{name: "blocking rule", url: "https://example.com/ads/x", want: rule.Abort, rule: `example\.com/ads/`},
		{name: "exception wins regardless of order", url: "https://example.com/ads/required.js", want: rule.Allow, rule: `example\.com/ads/required`},
		{name: "empty response", url: "https://example.com/beacon", want: rule.Block, rule: `example\.com/beacon`},
		{name: "no rule", url: "https://example.com/video", want: rule.Allow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, matched := e.ActionFor(t.Context(), httptest.NewRequest("GET", tt.url, nil))
			if got != tt.want {
				t.Errorf("ActionFor(%s) = %s, want %s", tt.url, got, tt.want)
			}

			if (matched == nil) != (tt.rule == "") || matched != nil && matched.Text != tt.rule {
				t.Errorf("ActionFor(%s) rule = %v, want %q", tt.url, matched, tt.rule)
			}
		})
	}
}

func TestActionForUsesHostHeaderOfServerRequests(t *testing.T) {
	e := newEngine(newRule(`^https://api\.example\.com/v1/item$`, rule.Abort, nil))
	req := httptest.NewRequest("GET", "/v1/item", nil)
	req.Host = "API.example.com:443"

	if got, _ := e.ActionFor(t.Context(), req); got != rule.Abort {
		t.Errorf("ActionFor(Host: API.example.com:443, /v1/item) = %s, want %s", got, rule.Abort)
	}
}

func TestRewriteResponse(t *testing.T) {
	tests := []struct {
		name         string
		rules        []rule.Rule
		encoding     string
		wantBody     string
		wantEncoding string
	}{
		{name: "gzip decoded and rewritten", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, uppercase{})}, encoding: "gzip", wantBody: "HELLO"},
		{name: "plain rewritten", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, uppercase{})}, wantBody: "HELLO"},
		{name: "matching rules apply in order", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, uppercase{}), newRule(`/x`, rule.Rewrite, appendSuffix{})}, wantBody: "HELLO!"},
		{name: "any failure keeps the original", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, uppercase{}), newRule(`/x`, rule.Rewrite, uppercase{err: errors.New("boom")})}, encoding: "gzip", wantBody: "hello", wantEncoding: "gzip"},
		{name: "unsupported encoding keeps the original", rules: []rule.Rule{newRule(`/x`, rule.Rewrite, uppercase{})}, encoding: "br", wantBody: "hello", wantEncoding: "br"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEngine(tt.rules...)
			resp := newResponse(t, "hello", tt.encoding)

			e.RewriteResponse(t.Context(), httptest.NewRequest("GET", "https://example.com/x", nil), resp)

			if got := resp.Header.Get("Content-Encoding"); got != tt.wantEncoding {
				t.Errorf("Content-Encoding = %q, want %q", got, tt.wantEncoding)
			}

			if got := decodedBody(t, resp); got != tt.wantBody {
				t.Errorf("body = %q, want %q", got, tt.wantBody)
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

func TestRuleIndexAgreesWithScanningEveryRule(t *testing.T) {
	const list = `||example.com/a^
||www.example.com^$method=post
/a/b
||example.com
||www.example.com/a^
||example.org^
||cdn.example.org/a/b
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
	for _, method := range []string{"GET", "POST"} {
		for _, url := range urls {
			req := httptest.NewRequest(method, url, nil)
			host, full := rule.RequestHost(req), rule.RequestURL(req)
			var want []string
			for _, r := range rs.Rules {
				if r.Match.IsMatch(method, full) {
					want = append(want, r.Text)
				}
			}

			var got []string
			for _, r := range ix.all(method, host, full) {
				got = append(got, r.Text)
			}

			if !slices.Equal(got, want) {
				t.Errorf("all(%s %s) = %q, want %q", method, url, got, want)
			}

			first, ok := ix.first(method, host, full)
			if wantFirst := len(want) > 0; ok != wantFirst || ok && first.Text != want[0] {
				t.Errorf("first(%s %s) = %q, %t, want the first of %q", method, url, first.Text, ok, want)
			}
		}
	}
}
