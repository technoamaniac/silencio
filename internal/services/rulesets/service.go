// Package rulesets is the service for rulesets: what is loaded, whether a host is intercepted, and the remote rulesets kept up to date.
package rulesets

import (
	"context"
	"net/netip"
	"net/url"
	"strings"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/library"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

const maxHostLength = 253

// Loaded is what silencio has loaded: the rulesets, and how many rules and hosts they hold.
type Loaded struct {
	Rulesets []*ruleset.Ruleset
	Rules    int
	Hosts    int
}

// Check says which rulesets make silencio intercept Host, none if it passes through.
type Check struct {
	Host    string
	Matches []library.Match
}

// Library is the loaded rulesets, which may change while silencio runs.
type Library interface {
	Rulesets() []*ruleset.Ruleset
	HostCount() int
	Lookup(host string) []library.Match
}

// Remote downloads the remote rulesets, which it does on a schedule too.
type Remote interface {
	Refresh(ctx context.Context) bool // False when a refresh was already running.
}

// Service is what the admin may do with rulesets.
type Service interface {
	// GetLoaded returns the loaded rulesets and the counts of their rules and hosts.
	GetLoaded(ctx context.Context) (*Loaded, error)

	// CheckHost says which rulesets intercept host, a domain or a pasted address that is reduced to its host name; it returns an invalid error if that is not a domain.
	CheckHost(ctx context.Context, host string) (*Check, error)

	// GetRemoteRulesets returns how each remote ruleset was last downloaded, by URL.
	GetRemoteRulesets(ctx context.Context) ([]*models.RemoteRuleset, error)

	// RefreshRemoteRulesets downloads every remote ruleset now and reports false if a refresh was already running.
	RefreshRemoteRulesets(ctx context.Context) (bool, error)
}

type service struct {
	dbClient *db.Client
	lib      Library
	remote   Remote
}

// New returns the Service for the rulesets in lib and the remote ones downloaded by remote, whose state is in dbClient.
func New(dbClient *db.Client, lib Library, remote Remote) Service {
	return &service{dbClient: dbClient, lib: lib, remote: remote}
}

func (s *service) GetLoaded(ctx context.Context) (*Loaded, error) {
	if err := auth.RequireAdmin(ctx); err != nil {
		return nil, err
	}

	loaded := &Loaded{Rulesets: s.lib.Rulesets(), Hosts: s.lib.HostCount()}
	for _, rs := range loaded.Rulesets {
		loaded.Rules += len(rs.Rules)
	}

	return loaded, nil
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

	return &Check{Host: host, Matches: s.lib.Lookup(host)}, nil
}

func (s *service) GetRemoteRulesets(ctx context.Context) ([]*models.RemoteRuleset, error) {
	if err := auth.RequireAdmin(ctx); err != nil {
		return nil, err
	}

	return s.dbClient.RemoteRulesets.GetRemoteRulesets(ctx)
}

func (s *service) RefreshRemoteRulesets(ctx context.Context) (bool, error) {
	if err := auth.RequireAdmin(ctx); err != nil {
		return false, err
	}

	return s.remote.Refresh(ctx), nil
}
