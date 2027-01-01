// Package engine decides what happens to each intercepted request and rewrites responses by applying rules.
package engine

import (
	"context"
	"iter"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/technoamaniac/silencio/internal/rule"
)

// Namer finds the hostname of a client address, or "" if it has none; it must not wait.
type Namer interface {
	Name(ip netip.Addr) string
}

// Engine applies rules to requests and responses; its rules never change, and it is safe for concurrent use.
type Engine struct {
	allowRules   ruleIndex
	blockRules   ruleIndex
	rewriteRules ruleIndex
	namer        Namer
	log          *slog.Logger
}

// New builds an Engine from rules in ruleset order; namer, which may be nil, finds the hostnames that rules can name clients by, and is only asked if some rule does.
func New(rules []rule.Rule, namer Namer, log *slog.Logger) *Engine {
	if !namesClients(rules) {
		namer = nil
	}

	e := &Engine{namer: namer, log: log}
	for _, r := range rules {
		switch r.Action {
		case rule.Allow:
			e.allowRules.add(r)
		case rule.Rewrite:
			e.rewriteRules.add(r)
		default:
			e.blockRules.add(r)
		}
	}

	return e
}

// Decision is what the engine decided for one request, once, so a reload can't change it halfway.
type Decision struct {
	Action   rule.Action
	Rule     *rule.Rule  // The rule that decided Action, nil when none matched.
	rewrites []rule.Rule // The rewrite rules matching an allowed request, in ruleset order.
	log      *slog.Logger
}

// Decide returns Allow, Block or Abort for req, the rule that decided it, and the rewrite rules for its response; as in filter lists, an exception beats any blocking rule.
func (e *Engine) Decide(ctx context.Context, req *http.Request) Decision {
	host, url, client := rule.RequestHost(req), rule.RequestURL(req), e.clientOf(req)
	if r, ok := e.allowRules.first(req.Method, host, url, client); ok {
		return Decision{Action: rule.Allow, Rule: &r, rewrites: e.rewriteRules.all(req.Method, host, url, client), log: e.log}
	}

	r, ok := e.blockRules.first(req.Method, host, url, client)
	if !ok {
		return Decision{Action: rule.Allow, rewrites: e.rewriteRules.all(req.Method, host, url, client), log: e.log}
	}

	e.log.InfoContext(ctx, "request blocked", "ruleset", r.Ruleset, "rule", r.Text, "action", r.Action)

	return Decision{Action: r.Action, Rule: &r, log: e.log}
}

// IsRewritable reports whether a rewrite rule matches the request, so the proxy only buffers bodies it must.
func (d Decision) IsRewritable() bool {
	return len(d.rewrites) > 0
}

// Ran is a rewrite rule run on a response and how many items it removed, which may be none.
type Ran struct {
	Rule    rule.Rule
	Removed int
}

// Rewrite is what rewriting one response did; its zero value means no rule ran, and the body changed only if Removed is above zero.
type Rewrite struct {
	Ran        []Ran // Every rule run on the body, in order; none removed anything if one failed, as the original body is then kept.
	Removed    int   // Items removed by all the rules together.
	SizeBefore int   // Decoded body size before and after a change, in bytes.
	SizeAfter  int
}

// RewriteResponse applies the request's rewrite rules to resp in order and leaves the original response untouched if any step fails.
func (d Decision) RewriteResponse(ctx context.Context, req *http.Request, resp *http.Response) Rewrite {
	if len(d.rewrites) == 0 || resp.StatusCode != http.StatusOK || req.Method == http.MethodHead {
		return Rewrite{}
	}

	body, err := readDecodedBody(resp)
	if err != nil {
		d.log.WarnContext(ctx, "could not read response body", "path", req.URL.Path, "err", err)

		return Rewrite{}
	}

	result := Rewrite{SizeBefore: len(body)}
	for _, r := range d.rewrites {
		applied, err := r.Transform.Apply(ctx, req, body)
		if err != nil {
			d.log.WarnContext(ctx, "transform failed, forwarding original body", "ruleset", r.Ruleset, "rule", r.Text, "err", err)
			// The original body goes out, so no rule removed anything.
			result.Ran = append(result.Ran, Ran{Rule: r})
			for i := range result.Ran {
				result.Ran[i].Removed = 0
			}

			return Rewrite{Ran: result.Ran}
		}

		result.Ran = append(result.Ran, Ran{Rule: r, Removed: applied.Removed})
		if applied.Removed > 0 {
			body = applied.Body
			result.Removed += applied.Removed
		}
	}

	if result.Removed == 0 {
		return Rewrite{Ran: result.Ran}
	}

	var texts []string
	for _, ran := range result.Ran {
		if ran.Removed > 0 {
			texts = append(texts, ran.Rule.Text)
		}
	}

	d.log.InfoContext(ctx, "response rewritten", "path", req.URL.Path, "rules", texts, "removed", result.Removed)
	setBody(resp, body)
	result.SizeAfter = len(body)

	return result
}

// clientOf returns who made req: its address and, if there is a namer, its hostname.
func (e *Engine) clientOf(req *http.Request) rule.Client {
	var client rule.Client
	if addr, err := netip.ParseAddrPort(req.RemoteAddr); err == nil {
		client.Addr = addr.Addr().Unmap()
	}

	if e.namer != nil && client.Addr.IsValid() {
		client.Name = strings.ToLower(strings.TrimSuffix(e.namer.Name(client.Addr), "."))
	}

	return client
}

// ruleIndex groups rules by the host they are anchored on, so a request is tried only against its own host's rules and those without one, as ad blockers bucket filters; its zero value is empty and ready to use.
type ruleIndex struct {
	rules      []rule.Rule
	byHost     map[string][]int // Positions in rules, ascending, of the rules for each host.
	unanchored []int
}

func (ix *ruleIndex) add(r rule.Rule) {
	position := len(ix.rules)
	ix.rules = append(ix.rules, r)
	if r.Match.Host == "" {
		ix.unanchored = append(ix.unanchored, position)

		return
	}

	if ix.byHost == nil {
		ix.byHost = map[string][]int{}
	}

	ix.byHost[r.Match.Host] = append(ix.byHost[r.Match.Host], position)
}

// candidates yields the positions of the rules that can match host: those without a host, then those for host and each of its parent domains.
func (ix *ruleIndex) candidates(host string) iter.Seq[[]int] {
	return func(yield func([]int) bool) {
		if !yield(ix.unanchored) {
			return
		}

		for name := host; ; {
			if positions, ok := ix.byHost[name]; ok && !yield(positions) {
				return
			}

			_, rest, found := strings.Cut(name, ".")
			if !found {
				return
			}

			name = rest
		}
	}
}

// first returns the earliest rule in ruleset order that matches.
func (ix *ruleIndex) first(method, host, url string, client rule.Client) (rule.Rule, bool) {
	best := -1
	for positions := range ix.candidates(host) {
		for _, p := range positions {
			if best >= 0 && p > best {
				break
			}

			if ix.rules[p].Match.IsMatch(method, url, client) {
				best = p

				break
			}
		}
	}

	if best < 0 {
		return rule.Rule{}, false
	}

	return ix.rules[best], true
}

// all returns every matching rule in ruleset order.
func (ix *ruleIndex) all(method, host, url string, client rule.Client) []rule.Rule {
	var matched []int
	for positions := range ix.candidates(host) {
		for _, p := range positions {
			if ix.rules[p].Match.IsMatch(method, url, client) {
				matched = append(matched, p)
			}
		}
	}

	if len(matched) == 0 {
		return nil
	}

	slices.Sort(matched)
	rules := make([]rule.Rule, len(matched))
	for i, p := range matched {
		rules[i] = ix.rules[p]
	}

	return rules
}

// namesClients reports whether any rule matches clients by hostname.
func namesClients(rules []rule.Rule) bool {
	return slices.ContainsFunc(rules, func(r rule.Rule) bool {
		return len(r.Match.Clients.Names) > 0 || len(r.Match.NotClients.Names) > 0
	})
}
