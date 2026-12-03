// Package rulebook holds the loaded rulesets and swaps them atomically when they are reloaded.
package rulebook

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/engine"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

// Rulebook is the current rules, the hosts they intercept and the rulesets they came from; it is safe for concurrent use.
type Rulebook struct {
	loader *ruleset.Loader
	dirs   []Dir
	log    *slog.Logger

	current atomic.Pointer[snapshot]
}

// snapshot is one loaded state, never modified after it is built.
type snapshot struct {
	rulesets  []*ruleset.Ruleset
	engine    *engine.Engine
	hosts     *domains.Set
	hostList  []string   // The set's domains, sorted, kept for browsing.
	byRuleset [][]string // Each ruleset's own domains, sorted, in rulesets order.
}

// Dir is a directory of *.txt rulesets and where they came from: ruleset.SourceFile or ruleset.SourceSubscription.
type Dir struct {
	Path   string
	Source string
}

// New loads every *.txt file in dirs, in order, and fails if any ruleset is invalid.
func New(loader *ruleset.Loader, log *slog.Logger, dirs ...Dir) (*Rulebook, error) {
	b := &Rulebook{loader: loader, dirs: dirs, log: log}
	if err := b.Reload(); err != nil {
		return nil, err
	}

	return b, nil
}

// Reload loads the rulesets again and swaps them in; if any is invalid, the current ones stay.
func (b *Rulebook) Reload() error {
	var rulesets []*ruleset.Ruleset
	var rules []rule.Rule
	var hosts []string
	for _, dir := range b.dirs {
		files, err := filepath.Glob(filepath.Join(dir.Path, "*.txt"))
		if err != nil {
			return err
		}

		for _, file := range files {
			rs, err := b.load(file, dir.Source)
			if err != nil {
				return fmt.Errorf("loading ruleset: %w", err)
			}

			for _, skipped := range rs.Skipped {
				b.log.Warn("skipped unsupported ruleset line", "ruleset", rs.Name, "line", skipped.Line, "reason", skipped.Reason)
			}

			rulesets = append(rulesets, rs)
			rules = append(rules, rs.Rules...)
			hosts = append(hosts, rs.Domains.List()...)
		}
	}

	b.current.Store(&snapshot{rulesets: rulesets, engine: engine.New(rules, b.log), hosts: domains.NewSet(hosts)})

	return nil
}

// load parses one file; a subscription without a "! Title:" line is named after the hash in its file name, because the rest of that name comes from the URL, which may hold an access token.
func (b *Rulebook) load(file, source string) (*ruleset.Ruleset, error) {
	name := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	if source == ruleset.SourceSubscription {
		name = "Subscription " + name[strings.LastIndex(name, "-")+1:]
	}

	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}

	defer f.Close()
	rs, err := b.loader.Load(name, f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}

	rs.Source = source
	rs.Key = strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))

	return rs, nil
}

// Rulesets returns the loaded rulesets; callers must not modify them.
func (b *Rulebook) Rulesets() []*ruleset.Ruleset {
	return b.current.Load().rulesets
}

// Hosts returns the intercepted hosts, each standing for its subdomains too.
func (b *Rulebook) Hosts() []string {
	return b.current.Load().hosts.List()
}

// HostCount returns how many domains silencio intercepts.
func (b *Rulebook) HostCount() int {
	return b.current.Load().hosts.Len()
}

// Match says a ruleset lists a domain that covers the one asked about, which may be the domain itself or a parent of it.
type Match struct {
	List  string
	Entry string
}

// Lookup returns every ruleset that makes silencio intercept host.
func (b *Rulebook) Lookup(host string) []Match {
	var matches []Match
	for _, rs := range b.current.Load().rulesets {
		if entry, ok := rs.Domains.Covering(host); ok {
			matches = append(matches, Match{List: rs.Name, Entry: entry})
		}
	}

	return matches
}

// Contains reports whether silencio intercepts host.
func (b *Rulebook) Contains(host string) bool {
	return b.current.Load().hosts.Contains(host)
}

// ActionFor returns what to do with req; see engine.Engine.
func (b *Rulebook) ActionFor(ctx context.Context, req *http.Request) (rule.Action, *rule.Rule) {
	return b.current.Load().engine.ActionFor(ctx, req)
}

// WillRewrite reports whether a rewrite rule matches req; see engine.Engine.
func (b *Rulebook) WillRewrite(req *http.Request) bool {
	return b.current.Load().engine.WillRewrite(req)
}

// RewriteResponse applies the matching rewrite rules to resp; see engine.Engine.
func (b *Rulebook) RewriteResponse(ctx context.Context, req *http.Request, resp *http.Response) engine.Rewrite {
	return b.current.Load().engine.RewriteResponse(ctx, req, resp)
}
