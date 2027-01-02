// Package engine decides what happens to each intercepted request and rewrites responses by applying rules.
package engine

import (
	"context"
	"iter"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/rule"
)

// hostNames finds what look like host names in a rule's pattern: labels of letters, digits and hyphens joined by dots.
var hostNames = regexp.MustCompile(`[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+`)

// Namer finds the hostname of a client address, or "" if it has none; it must not wait.
type Namer interface {
	Name(ip netip.Addr) string
}

// Engine applies rules to requests and responses; its rules never change, and it is safe for concurrent use.
type Engine struct {
	allowRules   ruleIndex
	blockRules   ruleIndex
	rewriteRules ruleIndex
	hostBlocks   map[string][]int        // For each host, the positions in blockRules, ascending, of the rules that drop every request to it from the clients they apply to, as BlocksHost describes.
	hostKept     map[string]struct{}     // Hosts an exception or $redirect rule is anchored on or names, whichever clients it applies to, as a device may look a host up from another address than it connects from, so requests to them and their subdomains may not all be dropped.
	hostAllowed  map[string][]rule.Match // For each host, the exceptions that let it through whole for the clients they apply to, which alone lift a host list's block.
	hostList     *domains.Blocklist      // Hosts that host lists block at DNS, or allow.
	redirects    ruleIndex               // The $dnsrewrite rules, by the host they redirect.
	redirectsOff map[string][]rule.Match // For each host, the $dnsrewrite exceptions that turn off redirects of it and its subdomains for the clients they apply to.
	namer        Namer
	log          *slog.Logger
}

// New builds an Engine from rules in ruleset order and hostList, which BlocksHost also answers from and may be nil; namer, which may be nil, finds the hostnames that rules can name clients by, and is only asked if some rule does.
func New(rules []rule.Rule, hostList *domains.Blocklist, namer Namer, log *slog.Logger) *Engine {
	if !namesClients(rules) {
		namer = nil
	}

	e := &Engine{hostBlocks: map[string][]int{}, hostKept: map[string]struct{}{}, hostAllowed: map[string][]rule.Match{}, hostList: hostList, redirectsOff: map[string][]rule.Match{}, namer: namer, log: log}
	for _, r := range rules {
		// $dnsrewrite rules act at DNS alone, so they never decide a request.
		if r.DNSRewrite != nil {
			if r.Action == rule.Redirect {
				e.redirects.add(r)
			} else {
				e.redirectsOff[r.Host] = append(e.redirectsOff[r.Host], r.Match)
			}

			continue
		}

		if r.Action == rule.Allow || r.Action == rule.Block {
			for _, host := range keptBy(r) {
				e.hostKept[host] = struct{}{}
			}
		}

		if r.Action == rule.Allow && isWholeHost(r) {
			e.hostAllowed[r.Host] = append(e.hostAllowed[r.Host], r.Match)
		}

		switch r.Action {
		case rule.Allow:
			e.allowRules.add(r)
		case rule.Rewrite:
			e.rewriteRules.add(r)
		default:
			e.blockRules.add(r)
			if dropsWholeHost(r) {
				e.hostBlocks[r.Host] = append(e.hostBlocks[r.Host], len(e.blockRules.rules)-1)
			}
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

// BlocksHost returns the earliest rule that drops every request to host from the client at addr, unless an exception or $redirect rule for any client names host or a parent domain, so the proxy decides each request by the address it comes from; or else the host list entry that blocks host, which only an exception for the whole host or a parent, for this client, lifts, as no request to it reaches the proxy; an invalid addr asks for a client no $client names.
func (e *Engine) BlocksHost(host string, addr netip.Addr) (rule.Rule, bool) {
	listed, isListed := e.hostList.Find(host)
	if isListed && listed.Kind == domains.Allow {
		return rule.Rule{}, false
	}

	client := e.client(addr)
	best, kept := -1, false
	for name := range domainsOf(host) {
		if hasClient(e.hostAllowed[name], client) {
			return rule.Rule{}, false
		}

		if _, ok := e.hostKept[name]; ok {
			kept = true
		}

		for _, p := range e.hostBlocks[name] {
			if best >= 0 && p > best {
				break
			}

			if e.blockRules.rules[p].Match.HasClient(client) {
				best = p

				break
			}
		}
	}

	switch {
	case best >= 0 && !kept:
		return e.blockRules.rules[best], true
	case isListed:
		return listedRule(listed), true
	default:
		return rule.Rule{}, false
	}
}

// RedirectsHost returns the $dnsrewrite rules that answer lookups of host from the client at addr: the earliest that names another name, or else every one that gives an address, in ruleset order; none if an exception for host or a parent turns them off for this client, and a rule never redirects a lookup of its own target or the target's subdomains, so a site can be sent to one of its subdomains.
func (e *Engine) RedirectsHost(host string, addr netip.Addr) []rule.Rule {
	if len(e.redirects.rules) == 0 {
		return nil
	}

	client := e.client(addr)
	var matched []int
	for name := range domainsOf(host) {
		if hasClient(e.redirectsOff[name], client) {
			return nil
		}

		for _, p := range e.redirects.byHost[name] {
			if r := e.redirects.rules[p]; !isWithin(host, r.DNSRewrite.Name) && r.Match.HasClient(client) {
				matched = append(matched, p)
			}
		}
	}

	slices.Sort(matched)
	var redirecting []rule.Rule
	for _, p := range matched {
		r := e.redirects.rules[p]
		if r.DNSRewrite.Name != "" {
			return []rule.Rule{r}
		}

		redirecting = append(redirecting, r)
	}

	return redirecting
}

// IsRewritable reports whether a rewrite rule matches the request, so the proxy only buffers bodies it must.
func (d Decision) IsRewritable() bool {
	return len(d.rewrites) > 0
}

// RuleRun is one rewrite rule run on a response and how many items it removed, which may be none.
type RuleRun struct {
	Rule    rule.Rule
	Removed int
	Failed  bool // The rule couldn't edit the body, so the original went out and no rule's edits were kept.
}

// Rewrite is what rewriting one response did; its zero value means no rule ran, and the body changed only if Removed is above zero.
type Rewrite struct {
	Runs       []RuleRun // Every rule run on the body, in order, up to one that failed, after which none removed anything, as the original body is kept.
	Removed    int       // Items removed by all the rules together.
	SizeBefore int       // Decoded body size before and after a change, in bytes.
	SizeAfter  int
}

// RewriteResponse applies the request's rewrite rules to resp in order, buffering its body within budget until the body is closed, and leaves the original response untouched if any step fails.
func (d Decision) RewriteResponse(ctx context.Context, req *http.Request, resp *http.Response, budget *Budget) Rewrite {
	if len(d.rewrites) == 0 || resp.StatusCode != http.StatusOK || req.Method == http.MethodHead {
		return Rewrite{}
	}

	body, taken, err := readDecodedBody(resp, budget)
	defer holdBody(resp, budget, taken)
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
			result.Runs = append(result.Runs, RuleRun{Rule: r, Failed: true})
			for i := range result.Runs {
				result.Runs[i].Removed = 0
			}

			return Rewrite{Runs: result.Runs}
		}

		result.Runs = append(result.Runs, RuleRun{Rule: r, Removed: applied.Removed})
		if applied.Removed > 0 {
			body = applied.Body
			result.Removed += applied.Removed
		}
	}

	if result.Removed == 0 {
		return Rewrite{Runs: result.Runs}
	}

	var texts []string
	for _, run := range result.Runs {
		if run.Removed > 0 {
			texts = append(texts, run.Rule.Text)
		}
	}

	d.log.InfoContext(ctx, "response rewritten", "path", req.URL.Path, "rules", texts, "removed", result.Removed)
	setBody(resp, body)
	result.SizeAfter = len(body)

	return result
}

// clientOf returns who made req: its address and, if there is a namer, its hostname.
func (e *Engine) clientOf(req *http.Request) rule.Client {
	addr, _ := netip.ParseAddrPort(req.RemoteAddr)

	return e.client(addr.Addr())
}

// client returns the client at addr, with its hostname if there is a namer.
func (e *Engine) client(addr netip.Addr) rule.Client {
	client := rule.Client{Addr: addr.Unmap()}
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

		for name := range domainsOf(host) {
			if positions, ok := ix.byHost[name]; ok && !yield(positions) {
				return
			}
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

// domainsOf yields host and then each of its parent domains, up to the last label.
func domainsOf(host string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for name := host; ; {
			if !yield(name) {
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

// isWithin reports whether host is domain or one of its subdomains.
func isWithin(host, domain string) bool {
	rest, found := strings.CutSuffix(host, domain)

	return found && (rest == "" || strings.HasSuffix(rest, "."))
}

// keptBy returns the hosts r keeps out of DNS blocking: the one it is anchored on, or, when it ends the host with no separator, the host names its pattern mentions, such as ads.example.com in "|https://ads.example.com/ok" or "||ads.example.com*/ok".
func keptBy(r rule.Rule) []string {
	if r.Match.Host != "" {
		return []string{r.Match.Host}
	}

	pattern, _, _ := strings.Cut(strings.ToLower(r.Text), "$")

	return hostNames.FindAllString(pattern, -1)
}

// listedRule is the rule a host list entry that blocks stands for, written as the live feed and counts show it.
func listedRule(entry domains.Entry) rule.Rule {
	text := entry.Name
	if entry.Kind == domains.BlockSubdomains {
		text = "||" + entry.Name + "^"
	}

	return rule.Rule{Ruleset: entry.List, Text: text, Host: entry.Name, Action: rule.Abort}
}

// dropsWholeHost reports whether r aborts every request to its host and subdomains from the clients it applies to.
func dropsWholeHost(r rule.Rule) bool {
	return r.Action == rule.Abort && isWholeHost(r)
}

// isWholeHost reports whether r matches every request to its host and subdomains from the clients it applies to.
func isWholeHost(r rule.Rule) bool {
	return r.HostOnly && len(r.Match.Methods) == 0 && len(r.Match.NotMethods) == 0
}

// hasClient reports whether any of matches applies to client.
func hasClient(matches []rule.Match, client rule.Client) bool {
	return slices.ContainsFunc(matches, func(m rule.Match) bool { return m.HasClient(client) })
}

// namesClients reports whether any rule matches clients by hostname.
func namesClients(rules []rule.Rule) bool {
	return slices.ContainsFunc(rules, func(r rule.Rule) bool {
		return len(r.Match.Clients.Names) > 0 || len(r.Match.NotClients.Names) > 0
	})
}
