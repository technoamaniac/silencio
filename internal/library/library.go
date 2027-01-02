// Package library holds the loaded rulesets and swaps them atomically when they are reloaded.
package library

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/engine"
	"github.com/technoamaniac/silencio/internal/limits"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/ruleset/source"
	"github.com/technoamaniac/silencio/internal/transform"
)

// maxLoggedHosts is how many newly intercepted or redirected hosts a reload names in its log line.
const maxLoggedHosts = 20

// retiredFor is how long a host a reload stopped intercepting is still passed through by the proxy, so devices that cached silencio's address for it still reach it.
const retiredFor = time.Hour

// Library is the current rules, the hosts they intercept and the rulesets they came from; it is safe for concurrent use.
type Library struct {
	transforms *transform.Registry
	sources    []source.RulesetSource
	namer      engine.Namer
	log        *slog.Logger
	now        func() time.Time

	current atomic.Pointer[snapshot]
	status  atomic.Pointer[Status]

	reloading sync.Mutex // Held for a whole reload, so two never build on the same state.
	tried     []byte     // The fingerprint of the files the last reload read; reloading guards it.
}

// Status is how the last reload went.
type Status struct {
	LoadedAt time.Time // When the rulesets in use were loaded.
	Err      error     // Why the last reload failed, so the rulesets in use are older than the files; nil if it succeeded.
}

// snapshot is one loaded state, never modified after it is built.
type snapshot struct {
	rulesets   []*ruleset.Ruleset
	engine     *engine.Engine
	hosts      *domains.Set       // The hosts silencio intercepts.
	redirected *domains.Set       // The hosts rules redirect at DNS.
	hostList   *domains.Blocklist // The hosts that host lists block at DNS, or allow.
	retired    []retired          // Hosts of earlier states, oldest first.
}

// retired is the hosts a state intercepted before a reload replaced it, and until when they are still passed through.
type retired struct {
	hosts *domains.Set
	until time.Time
}

// New loads the rulesets of every source, in order, with body-editing modifiers from transforms, and fails if any ruleset is invalid; namer, which may be nil, finds the hostnames rules can name clients by.
func New(transforms *transform.Registry, namer engine.Namer, log *slog.Logger, sources ...source.RulesetSource) (*Library, error) {
	l := &Library{transforms: transforms, sources: sources, namer: namer, log: log, now: time.Now}
	if err := l.Reload(); err != nil {
		return nil, err
	}

	return l, nil
}

// Reload loads the rulesets again and swaps them in; if any is invalid, the current ones stay.
func (l *Library) Reload() error {
	l.reloading.Lock()
	defer l.reloading.Unlock()

	return l.reload(l.fingerprint())
}

// ReloadIfChanged reloads the rulesets if their files changed since the last reload, as CoreDNS's reload plugin compares a hash of its Corefile, and reports whether it tried.
func (l *Library) ReloadIfChanged() (bool, error) {
	l.reloading.Lock()
	defer l.reloading.Unlock()

	stamp := l.fingerprint()
	if bytes.Equal(stamp, l.tried) {
		return false, nil
	}

	return true, l.reload(stamp)
}

// Status returns how the last reload went.
func (l *Library) Status() Status {
	return *l.status.Load()
}

// Rulesets returns the loaded rulesets; callers must not modify them.
func (l *Library) Rulesets() []*ruleset.Ruleset {
	return l.current.Load().rulesets
}

// Hosts returns the intercepted hosts, each standing for its subdomains too.
func (l *Library) Hosts() []string {
	return l.current.Load().hosts.List()
}

// HostCount returns how many domains silencio intercepts, plus the entries of host lists.
func (l *Library) HostCount() int {
	current := l.current.Load()

	return current.hosts.Len() + current.hostList.Len()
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

// BlocksHost returns the rule, by the rules loaded now, that drops every request to host from the client at addr; see engine.Engine.
func (l *Library) BlocksHost(host string, addr netip.Addr) (rule.Rule, bool) {
	return l.current.Load().engine.BlocksHost(host, addr)
}

// RedirectsHost returns the rules, by the rules loaded now, that redirect lookups of host from the client at addr; see engine.Engine.
func (l *Library) RedirectsHost(host string, addr netip.Addr) []rule.Rule {
	return l.current.Load().engine.RedirectsHost(host, addr)
}

// Decide returns what to do with req and its response, by the rules loaded now; see engine.Engine.
func (l *Library) Decide(ctx context.Context, req *http.Request) engine.Decision {
	return l.current.Load().engine.Decide(ctx, req)
}

// reload loads the rulesets, whose files had fingerprint stamp, and records how it went; the caller holds reloading.
func (l *Library) reload(stamp []byte) error {
	l.tried = stamp
	if err := l.load(); err != nil {
		failed := &Status{Err: err}
		if previous := l.status.Load(); previous != nil {
			failed.LoadedAt = previous.LoadedAt
		}

		l.status.Store(failed)

		return err
	}

	l.status.Store(&Status{LoadedAt: l.now()})

	return nil
}

// load loads the rulesets and swaps them in; if any is invalid, the current ones stay.
func (l *Library) load() error {
	var rulesets []*ruleset.Ruleset
	var rules []rule.Rule
	var hosts, redirected []string
	loader, hostList := ruleset.NewLoader(l.transforms), domains.NewBlocklistBuilder()
	for _, source := range l.sources {
		loaded, err := source.Load(loader, hostList)
		if err != nil {
			return fmt.Errorf("loading %s rulesets: %w", source.Name(), err)
		}

		for _, rs := range loaded {
			if rs.Dropped {
				l.log.Warn("left out a host list, as the host lists reached the most entries kept at it or one before it", "ruleset", rs.Name, "max_entries", limits.BlocklistEntries)
			}

			if rs.SkippedCount > 0 {
				first := rs.Skipped[0]
				l.log.Warn("skipped unsupported ruleset lines", "ruleset", rs.Name, "count", rs.SkippedCount, "first_line", first.Line, "reason", first.Reason)
			}

			rulesets = append(rulesets, rs)
			rules = append(rules, rs.Rules...)
			hosts = append(hosts, rs.Domains.List()...)
		}
	}

	for _, r := range rules {
		if r.Action == rule.Redirect {
			redirected = append(redirected, r.Host)
		}
	}

	blocklist := hostList.Build()
	next := &snapshot{rulesets: rulesets, engine: engine.New(rules, blocklist, l.namer, l.log), hosts: domains.NewSet(hosts), redirected: domains.NewSet(redirected), hostList: blocklist}
	if previous := l.current.Load(); previous != nil {
		now := l.now()
		for _, r := range previous.retired {
			if now.Before(r.until) {
				next.retired = append(next.retired, r)
			}
		}

		next.retired = append(next.retired, retired{hosts: previous.hosts, until: now.Add(retiredFor)})

		// A changed ruleset can make silencio decrypt or redirect a new site, so every new host is logged where the admin can see it.
		l.logAdded("now intercepting new hosts", previous.hosts, next.hosts)
		l.logAdded("now redirecting new hosts", previous.redirected, next.redirected)
	}

	l.current.Store(next)

	return nil
}

// logAdded warns, with message, of the hosts in next that previous doesn't cover.
func (l *Library) logAdded(message string, previous, next *domains.Set) {
	var added []string
	for _, host := range next.List() {
		if _, ok := previous.Covering(host); !ok {
			added = append(added, host)
		}
	}

	if len(added) > 0 {
		l.log.Warn(message, "count", len(added), "hosts", added[:min(len(added), maxLoggedHosts)])
	}
}

// fingerprint hashes what identifies every file the sources would read.
func (l *Library) fingerprint() []byte {
	hash := sha256.New()
	for _, source := range l.sources {
		// A file that can't be read is hashed as its error, so the load that fails on it is tried, and logged, once.
		if err := source.Fingerprint(hash); err != nil {
			fmt.Fprintf(hash, "%v\x00", err)
		}
	}

	return hash.Sum(nil)
}
