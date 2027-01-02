// Package rulesets is the service for rulesets: what is loaded, which rules need updating, whether a host is intercepted, and the remote rulesets kept up to date.
package rulesets

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/library"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

const (
	maxHostLength = 253
	// staleWindow is how far back GetStaleRules looks, long enough that a rule for something used weekly has run.
	staleWindow = 7 * 24 * time.Hour
	// staleAfterRuns is how often a rewrite rule must have run without removing anything to be called stale, so a few responses without ads don't make it one.
	staleAfterRuns = 20
)

// Loaded is what silencio has loaded: the rulesets, and how many rules and hosts they hold, a host list's entries counting as both.
type Loaded struct {
	Rulesets []*ruleset.Ruleset
	Rules    int
	Hosts    int
}

// StaleRule is a loaded rewrite rule that ran often in the last week but removed nothing, as happens when a site changes the format the rule expects.
type StaleRule struct {
	RulesetKey string // The Key of the ruleset it is in.
	Rule       rule.Rule
	Runs       int64 // Responses it ran on.
}

// Check says which rulesets make silencio intercept Host, none if it passes through, which entry blocks it, if one does, and which rule redirects it, which comes first.
type Check struct {
	Host       string
	Matches    []library.Match
	Blocked    *library.Match
	Redirected *library.Match
}

// ReloadStatus says how the rulesets in use were loaded, and whether an update asked for is still running.
type ReloadStatus struct {
	library.Status
	Updating bool
}

// Library is the loaded rulesets, which may change while silencio runs.
type Library interface {
	Rulesets() []*ruleset.Ruleset
	HostCount() int
	Lookup(host string) []library.Match
	BlocksHost(host string, client netip.Addr) (rule.Rule, bool)
	RedirectsHost(host string, client netip.Addr) []rule.Rule
	Status() library.Status
}

// Flusher saves counts still in memory, so a read includes them.
type Flusher interface {
	Flush(ctx context.Context) error
}

// Refresher downloads the remote rulesets, which it does on a schedule too, then reloads every ruleset whose file changed, which it also does on its own.
type Refresher interface {
	Refresh()           // Asks for an update without waiting for it.
	IsRefreshing() bool // Whether an update asked for hasn't finished.
}

// Service is what the admin may do with rulesets.
type Service interface {
	// GetLoaded returns the loaded rulesets and the counts of their rules and hosts.
	GetLoaded(ctx context.Context) (*Loaded, error)

	// GetStaleRules returns the loaded rewrite rules that ran often in the last week but removed nothing, in ruleset order.
	GetStaleRules(ctx context.Context) ([]*StaleRule, error)

	// GetReloadStatus returns when the rulesets in use were loaded, why the files couldn't be loaded since, if they couldn't, and whether an update asked for is running.
	GetReloadStatus(ctx context.Context) (*ReloadStatus, error)

	// CheckHost says which rulesets intercept, block or redirect host, a domain or a pasted address that is reduced to its host name; it returns an invalid error if that is not a domain.
	CheckHost(ctx context.Context, host string) (*Check, error)

	// GetRemoteRulesets returns how each remote ruleset was last downloaded, by URL.
	GetRemoteRulesets(ctx context.Context) ([]*models.RemoteRuleset, error)

	// RefreshRulesets asks for every remote ruleset to be downloaded now, then every ruleset file that changed to be loaded, without waiting; GetReloadStatus says when it is done.
	RefreshRulesets(ctx context.Context) error
}

type service struct {
	dbClient  *db.Client
	lib       Library
	refresher Refresher
	counts    Flusher
	now       func() time.Time
}

// New returns the Service for the rulesets in lib, which refresher updates; dbClient holds the remote rulesets' downloads and what each rule did, which counts saves before each read.
func New(dbClient *db.Client, lib Library, refresher Refresher, counts Flusher) Service {
	return &service{dbClient: dbClient, lib: lib, refresher: refresher, counts: counts, now: time.Now}
}

func (s *service) GetLoaded(ctx context.Context) (*Loaded, error) {
	if err := auth.RequireAdmin(ctx); err != nil {
		return nil, err
	}

	loaded := &Loaded{Rulesets: s.lib.Rulesets(), Hosts: s.lib.HostCount()}
	for _, rs := range loaded.Rulesets {
		loaded.Rules += len(rs.Rules) + rs.Entries
	}

	return loaded, nil
}

func (s *service) GetStaleRules(ctx context.Context) ([]*StaleRule, error) {
	if err := auth.RequireAdmin(ctx); err != nil {
		return nil, err
	}

	if err := s.counts.Flush(ctx); err != nil {
		return nil, fmt.Errorf("saving counts before reading them: %w", err)
	}

	last := s.now().Unix() / 3600
	first := last - int64(staleWindow/time.Hour) + 1
	runs, err := s.totals(ctx, models.MetricRuleHits, first, last)
	if err != nil {
		return nil, err
	}

	removed, err := s.totals(ctx, models.MetricRuleRemoved, first, last)
	if err != nil {
		return nil, err
	}

	var stale []*StaleRule
	for _, rs := range s.lib.Rulesets() {
		seen := map[string]bool{} // A rule written twice is counted under one key, so it is listed once.
		for _, r := range rs.Rules {
			key := models.RuleKey(r.Ruleset, r.Text)
			if r.Action != rule.Rewrite || seen[key] || runs[key] < staleAfterRuns || removed[key] > 0 {
				continue
			}

			seen[key] = true
			stale = append(stale, &StaleRule{RulesetKey: rs.Key, Rule: r, Runs: runs[key]})
		}
	}

	return stale, nil
}

func (s *service) GetReloadStatus(ctx context.Context) (*ReloadStatus, error) {
	if err := auth.RequireAdmin(ctx); err != nil {
		return nil, err
	}

	return &ReloadStatus{Status: s.lib.Status(), Updating: s.refresher.IsRefreshing()}, nil
}

func (s *service) CheckHost(ctx context.Context, host string) (*Check, error) {
	if err := auth.RequireAdmin(ctx); err != nil {
		return nil, err
	}

	host = strings.ToLower(strings.TrimSpace(host))
	if strings.Contains(host, "/") {
		if u, err := url.Parse(host); err == nil && u.Host != "" {
			host = u.Hostname()
		} else if u, err := url.Parse("https://" + host); err == nil {
			host = u.Hostname()
		}
	}

	host = strings.TrimSuffix(host, ".")
	if _, ipErr := netip.ParseAddr(host); !strings.Contains(host, ".") || strings.Contains(host, "..") || strings.HasPrefix(host, ".") || strings.ContainsAny(host, " \t") || ipErr == nil || len(host) > maxHostLength {
		return nil, fault.Errorf(fault.Invalid, "a domain such as example.com is required")
	}

	check := &Check{Host: host, Matches: s.lib.Lookup(host)}
	// Asked for a device no $client names, as the check is for the network, not one device.
	if r, ok := s.lib.BlocksHost(host, netip.Addr{}); ok {
		check.Blocked = &library.Match{List: r.Ruleset, Entry: r.Text}
	}

	if redirecting := s.lib.RedirectsHost(host, netip.Addr{}); len(redirecting) > 0 {
		check.Redirected = &library.Match{List: redirecting[0].Ruleset, Entry: redirecting[0].Text}
	}

	return check, nil
}

func (s *service) GetRemoteRulesets(ctx context.Context) ([]*models.RemoteRuleset, error) {
	if err := auth.RequireAdmin(ctx); err != nil {
		return nil, err
	}

	return s.dbClient.RemoteRulesets.GetRemoteRulesets(ctx)
}

func (s *service) RefreshRulesets(ctx context.Context) error {
	if err := auth.RequireAdmin(ctx); err != nil {
		return err
	}

	s.refresher.Refresh()

	return nil
}

// totals returns what the counts saved under name add up to for each key, over the hours from first to last.
func (s *service) totals(ctx context.Context, name string, first, last int64) (map[string]int64, error) {
	rows, err := s.dbClient.Metrics.GetTopMetrics(ctx, &db.GetTopMetricsInput{Name: name, First: first, Last: last})
	if err != nil {
		return nil, err
	}

	totals := make(map[string]int64, len(rows))
	for _, row := range rows {
		totals[row.Key] = row.Value
	}

	return totals, nil
}
