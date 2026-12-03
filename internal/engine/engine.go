// Package engine decides what happens to each intercepted request and rewrites responses by applying rules.
package engine

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/technoamaniac/silencio/internal/rule"
)

// Engine applies rules to requests and responses; its rules never change, and it is safe for concurrent use.
type Engine struct {
	allowRules   []rule.Rule
	blockRules   []rule.Rule
	rewriteRules []rule.Rule
	log          *slog.Logger
}

// New builds an Engine from rules in ruleset order.
func New(rules []rule.Rule, log *slog.Logger) *Engine {
	e := &Engine{log: log}
	for _, r := range rules {
		switch r.Action {
		case rule.Allow:
			e.allowRules = append(e.allowRules, r)
		case rule.Rewrite:
			e.rewriteRules = append(e.rewriteRules, r)
		default:
			e.blockRules = append(e.blockRules, r)
		}
	}

	return e
}

// ActionFor returns Allow, Block or Abort for req, and the rule that decided it, nil when no rule matched; as in filter lists, an exception beats any blocking rule.
func (e *Engine) ActionFor(ctx context.Context, req *http.Request) (rule.Action, *rule.Rule) {
	url := rule.RequestURL(req)
	if r, ok := firstMatch(e.allowRules, req.Method, url); ok {
		return rule.Allow, &r
	}

	r, ok := firstMatch(e.blockRules, req.Method, url)
	if !ok {
		return rule.Allow, nil
	}

	e.log.InfoContext(ctx, "request blocked", "ruleset", r.Ruleset, "rule", r.Text, "action", r.Action)

	return r.Action, &r
}

// WillRewrite reports whether a rewrite rule matches req, so the proxy only buffers bodies it must.
func (e *Engine) WillRewrite(req *http.Request) bool {
	_, ok := firstMatch(e.rewriteRules, req.Method, rule.RequestURL(req))

	return ok
}

// Applied is a rewrite rule that removed something, and how much.
type Applied struct {
	Rule    rule.Rule
	Removed int
}

// Rewrite is what rewriting one response did; its zero value means the response was left alone.
type Rewrite struct {
	Applied    []Applied
	Removed    int // Items removed by all the applied rules together.
	SizeBefore int // Decoded body size before and after, in bytes.
	SizeAfter  int
}

// RewriteResponse applies every matching rewrite rule in order and leaves the original response untouched if any step fails.
func (e *Engine) RewriteResponse(ctx context.Context, req *http.Request, resp *http.Response) Rewrite {
	if resp.StatusCode != http.StatusOK || req.Method == http.MethodHead {
		return Rewrite{}
	}

	url := rule.RequestURL(req)
	var matching []rule.Rule
	for _, r := range e.rewriteRules {
		if r.Match.Matches(req.Method, url) {
			matching = append(matching, r)
		}
	}

	if len(matching) == 0 {
		return Rewrite{}
	}

	body, err := readDecodedBody(resp)
	if err != nil {
		e.log.WarnContext(ctx, "could not read response body", "path", req.URL.Path, "err", err)

		return Rewrite{}
	}

	result := Rewrite{SizeBefore: len(body)}
	for _, r := range matching {
		applied, err := r.Transform.Apply(ctx, req, body)
		if err != nil {
			e.log.WarnContext(ctx, "transform failed, forwarding original body", "ruleset", r.Ruleset, "rule", r.Text, "err", err)

			return Rewrite{}
		}

		if applied.Removed > 0 {
			body = applied.Body
			result.Removed += applied.Removed
			result.Applied = append(result.Applied, Applied{Rule: r, Removed: applied.Removed})
		}
	}

	if result.Removed == 0 {
		return Rewrite{}
	}

	texts := make([]string, len(result.Applied))
	for i, a := range result.Applied {
		texts[i] = a.Rule.Text
	}

	e.log.InfoContext(ctx, "response rewritten", "path", req.URL.Path, "rules", texts, "removed", result.Removed)
	setBody(resp, body)
	result.SizeAfter = len(body)

	return result
}

func firstMatch(rules []rule.Rule, method, url string) (rule.Rule, bool) {
	for _, r := range rules {
		if r.Match.Matches(method, url) {
			return r, true
		}
	}

	return rule.Rule{}, false
}
