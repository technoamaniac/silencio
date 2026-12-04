// Package library holds the loaded rulesets and swaps them atomically when they are reloaded.
package library

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/engine"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/ruleset/source"
)

// maxLoggedHosts is how many newly intercepted hosts a reload names in its log line.
const maxLoggedHosts = 20

// retiredFor is how long a host a reload stopped intercepting is still passed through by the proxy, so devices that cached silencio's address for it still reach it.
const retiredFor = time.Hour

// Library is the current rules, the hosts they intercept and the rulesets they came from; it is safe for concurrent use.
type Library struct {
	loader  *ruleset.Loader
	sources []source.RulesetSource
	namer   engine.Namer
	log     *slog.Logger
	now     func() time.Time

	current atomic.Pointer[snapshot]
}

// snapshot is one loaded state, never modified after it is built.
type snapshot struct {
	rulesets []*ruleset.Ruleset
	engine   *engine.Engine
	hosts    *domains.Set
	retired  []retired // Hosts of earlier states, oldest first.
}

// retired is the hosts a state intercepted before a reload replaced it, and until when they are still passed through.
type retired struct {
	hosts *domains.Set
	until time.Time
}

// New loads the rulesets of every source, in order, and fails if any ruleset is invalid; namer, which may be nil, finds the hostnames rules can name clients by.
func New(loader *ruleset.Loader, namer engine.Namer, log *slog.Logger, sources ...source.RulesetSource) (*Library, error) {
	l := &Library{loader: loader, sources: sources, namer: namer, log: log, now: time.Now}
	if err := l.Reload(); err != nil {
		return nil, err
	}

	return l, nil
}

// Reload loads the rulesets again and swaps them in; if any is invalid, the current ones stay.
func (l *Library) Reload() error {
	var rulesets []*ruleset.Ruleset
	var rules []rule.Rule
	var hosts []string
	for _, source := range l.sources {
		loaded, err := source.Load(l.loader)
		if err != nil {
			return fmt.Errorf("loading %s rulesets: %w", source.Name(), err)
		}

		for _, rs := range loaded {
			for _, skipped := range rs.Skipped {
				l.log.Warn("skipped unsupported ruleset line", "ruleset", rs.Name, "line", skipped.Line, "reason", skipped.Reason)
			}

			rulesets = append(rulesets, rs)
			rules = append(rules, rs.Rules...)
			hosts = append(hosts, rs.Domains.List()...)
		}
	}

	next := &snapshot{rulesets: rulesets, engine: engine.New(rules, l.namer, l.log), hosts: domains.NewSet(hosts)}
	if previous := l.current.Load(); previous != nil {
		now := l.now()
		for _, r := range previous.retired {
			if now.Before(r.until) {
				next.retired = append(next.retired, r)
			}
		}

		next.retired = append(next.retired, retired{hosts: previous.hosts, until: now.Add(retiredFor)})

		// A changed ruleset can make silencio decrypt a new site, so every new host is logged where the admin can see it.
		var added []string
		for _, host := range next.hosts.List() {
			if !previous.hosts.IsIntercepted(host) {
				added = append(added, host)
			}
		}

		if len(added) > 0 {
			l.log.Warn("now intercepting new hosts", "count", len(added), "hosts", added[:min(len(added), maxLoggedHosts)])
		}
	}

	l.current.Store(next)

	return nil
}

// Rulesets returns the loaded rulesets; callers must not modify them.
func (l *Library) Rulesets() []*ruleset.Ruleset {
	return l.current.Load().rulesets
}

// Hosts returns the intercepted hosts, each standing for its subdomains too.
func (l *Library) Hosts() []string {
	return l.current.Load().hosts.List()
}

// HostCount returns how many domains silencio intercepts.
func (l *Library) HostCount() int {
	return l.current.Load().hosts.Len()
}

// Match says a ruleset lists a domain that covers the one asked about, which may be the domain itself or a parent of it.
type Match struct {
	List  string
	Entry string
}

// Lookup returns every ruleset that makes silencio intercept host.
func (l *Library) Lookup(host string) []Match {
	var matches []Match
	for _, rs := range l.current.Load().rulesets {
		if entry, ok := rs.Domains.Covering(host); ok {
			matches = append(matches, Match{List: rs.Name, Entry: entry})
		}
	}

	return matches
}

// IsIntercepted reports whether silencio intercepts host.
func (l *Library) IsIntercepted(host string) bool {
	return l.current.Load().hosts.IsIntercepted(host)
}

// WasIntercepted reports whether silencio intercepted host before a reload within the last hour, so a device may still send it to silencio from its DNS cache.
func (l *Library) WasIntercepted(host string) bool {
	now := l.now()
	for _, r := range l.current.Load().retired {
		if now.Before(r.until) && r.hosts.IsIntercepted(host) {
			return true
		}
	}

	return false
}

// ActionFor returns what to do with req; see engine.Engine.
func (l *Library) ActionFor(ctx context.Context, req *http.Request) (rule.Action, *rule.Rule) {
	return l.current.Load().engine.ActionFor(ctx, req)
}

// IsRewritable reports whether a rewrite rule matches req; see engine.Engine.
func (l *Library) IsRewritable(req *http.Request) bool {
	return l.current.Load().engine.IsRewritable(req)
}

// RewriteResponse applies the matching rewrite rules to resp; see engine.Engine.
func (l *Library) RewriteResponse(ctx context.Context, req *http.Request, resp *http.Response) engine.Rewrite {
	return l.current.Load().engine.RewriteResponse(ctx, req, resp)
}
