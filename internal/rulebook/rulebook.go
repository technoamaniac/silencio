// Package rulebook holds the loaded rulesets and swaps them atomically when they are reloaded.
package rulebook

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"sync/atomic"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/engine"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

// Rulebook is the current rules, the hosts they intercept and the rulesets they came from; it is safe for concurrent use.
type Rulebook struct {
	loader *ruleset.Loader
	dirs   []string
	log    *slog.Logger

	current atomic.Pointer[snapshot]
}

// snapshot is one loaded state, never modified after it is built.
type snapshot struct {
	rulesets []*ruleset.Ruleset
	engine   *engine.Engine
	hosts    *domains.Set
}

// New loads every *.txt file in dirs, in order, and fails if any ruleset is invalid.
func New(loader *ruleset.Loader, log *slog.Logger, dirs ...string) (*Rulebook, error) {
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
		files, err := filepath.Glob(filepath.Join(dir, "*.txt"))
		if err != nil {
			return err
		}

		for _, file := range files {
			rs, err := b.loader.LoadFile(file)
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

// Rulesets returns the loaded rulesets; callers must not modify them.
func (b *Rulebook) Rulesets() []*ruleset.Ruleset {
	return b.current.Load().rulesets
}

// Hosts returns the intercepted hosts, each standing for its subdomains too.
func (b *Rulebook) Hosts() []string {
	return b.current.Load().hosts.List()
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
func (b *Rulebook) RewriteResponse(ctx context.Context, req *http.Request, resp *http.Response) ([]rule.Rule, int) {
	return b.current.Load().engine.RewriteResponse(ctx, req, resp)
}
