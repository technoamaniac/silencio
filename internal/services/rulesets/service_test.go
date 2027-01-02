package rulesets

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/library"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

// fakeLibrary holds a ruleset that covers example.com and its subdomains, with a blocking rule and a rewrite rule, and another with two rewrite rules; a host list blocks ads.example.net.
type fakeLibrary struct{}

func (fakeLibrary) Rulesets() []*ruleset.Ruleset {
	return []*ruleset.Ruleset{
		{Name: "Example", Key: "example", Rules: []rule.Rule{
			{Ruleset: "Example", Line: 1, Text: "||ads.example.com^", Action: rule.Abort},
			{Ruleset: "Example", Line: 2, Text: "||api.example.com/feed^$feed", Action: rule.Rewrite},
		}},
		{Name: "Other", Key: "other", Rules: []rule.Rule{
			{Ruleset: "Other", Line: 1, Text: "||api.example.com/old^$old", Action: rule.Rewrite},
			{Ruleset: "Other", Line: 2, Text: "||api.example.com/rare^$rare", Action: rule.Rewrite},
			{Ruleset: "Other", Line: 3, Text: "||api.example.com/old^$old", Action: rule.Rewrite},
		}},
	}
}

func (fakeLibrary) HostCount() int { return 4 }

func (fakeLibrary) Lookup(host string) []library.Match {
	if host == "example.com" || strings.HasSuffix(host, ".example.com") {
		return []library.Match{{List: "Example", Entry: "example.com"}}
	}

	return nil
}

func (fakeLibrary) RedirectsHost(host string, _ netip.Addr) []rule.Rule {
	if host == "search.example.net" {
		return []rule.Rule{{Ruleset: "Example", Text: "||search.example.net^$dnsrewrite=safe.example.net", Action: rule.Redirect}}
	}

	return nil
}

func (fakeLibrary) BlocksHost(host string, _ netip.Addr) (rule.Rule, bool) {
	if host == "ads.example.net" || host == "search.example.net" {
		return rule.Rule{Ruleset: "Hosts", Text: "ads.example.net", Action: rule.Abort}, true
	}

	return rule.Rule{}, false
}

// Status reports the last reload failing, keeping the rulesets loaded earlier.
func (fakeLibrary) Status() library.Status {
	return library.Status{LoadedAt: time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC), Err: errors.New("line 3: broken")}
}

func TestGetLoaded(t *testing.T) {
	svc := New(newDB(t), fakeLibrary{}, &fakeRemote{}, &fakeFlusher{})
	if _, err := svc.GetLoaded(t.Context()); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("GetLoaded without a caller = %v, want an unauthorized error", err)
	}

	if _, err := svc.GetLoaded(auth.WithCaller(t.Context(), auth.NewUserCaller(models.User{Username: "someone"}))); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("GetLoaded as a user who is not the admin = %v, want an unauthorized error", err)
	}

	loaded, err := svc.GetLoaded(adminContext(t))
	if err != nil || len(loaded.Rulesets) != 2 || loaded.Rules != 5 || loaded.Hosts != 4 {
		t.Errorf("GetLoaded() = %+v, %v, want 2 rulesets, 5 rules and 4 hosts", loaded, err)
	}
}

func TestGetStaleRules(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 30, 0, 0, time.UTC)
	thisHour, firstHour := now.Unix()/3600, now.Unix()/3600-7*24+1
	conn := newDB(t)
	counts := []*models.Metric{
		{Hour: thisHour, Name: models.MetricRuleHits, Key: models.RuleKey("Example", "||ads.example.com^"), Value: 50}, // Blocks, so never stale.
		{Hour: thisHour, Name: models.MetricRuleHits, Key: models.RuleKey("Example", "||api.example.com/feed^$feed"), Value: 30},
		{Hour: thisHour, Name: models.MetricRuleRemoved, Key: models.RuleKey("Example", "||api.example.com/feed^$feed"), Value: 12},
		{Hour: thisHour, Name: models.MetricRuleHits, Key: models.RuleKey("Other", "||api.example.com/old^$old"), Value: staleAfterRuns - 1},
		{Hour: firstHour, Name: models.MetricRuleHits, Key: models.RuleKey("Other", "||api.example.com/old^$old"), Value: 1},
		{Hour: thisHour, Name: models.MetricRuleHits, Key: models.RuleKey("Other", "||api.example.com/rare^$rare"), Value: staleAfterRuns - 1},
		{Hour: firstHour - 1, Name: models.MetricRuleHits, Key: models.RuleKey("Other", "||api.example.com/rare^$rare"), Value: 5}, // Before the window.
	}
	if err := conn.Metrics.Update(t.Context(), counts); err != nil {
		t.Fatal(err)
	}

	flusher := &fakeFlusher{}
	svc := New(conn, fakeLibrary{}, &fakeRemote{}, flusher)
	svc.(*service).now = func() time.Time { return now }

	if _, err := svc.GetStaleRules(t.Context()); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("GetStaleRules without a caller = %v, want an unauthorized error", err)
	}

	stale, err := svc.GetStaleRules(adminContext(t))
	if err != nil || flusher.flushes != 1 {
		t.Fatalf("GetStaleRules() = %v after %d flushes, want no error after one flush", err, flusher.flushes)
	}

	var got []string
	for _, s := range stale {
		got = append(got, fmt.Sprintf("%s %s:%d ran %d", s.RulesetKey, s.Rule.Ruleset, s.Rule.Line, s.Runs))
	}

	// Only the rewrite rule that ran staleAfterRuns times in the window, counting its first hour, and removed nothing, listed once though written twice.
	if want := []string{"other Other:1 ran 20"}; !slices.Equal(got, want) {
		t.Errorf("GetStaleRules() = %v, want %v", got, want)
	}

	flusher.err = errors.New("disk full")
	if _, err := svc.GetStaleRules(adminContext(t)); !errors.Is(err, flusher.err) {
		t.Errorf("GetStaleRules() when saving counts fails = %v, want that error", err)
	}
}

func TestGetReloadStatus(t *testing.T) {
	svc := New(newDB(t), fakeLibrary{}, &fakeRemote{}, &fakeFlusher{})
	if _, err := svc.GetReloadStatus(t.Context()); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("GetReloadStatus without a caller = %v, want an unauthorized error", err)
	}

	if status, err := svc.GetReloadStatus(adminContext(t)); err != nil || status.Err == nil || status.LoadedAt.IsZero() {
		t.Errorf("GetReloadStatus() as admin = %+v, %v, want the library's status", status, err)
	}
}

func TestCheckHost(t *testing.T) {
	svc := New(newDB(t), fakeLibrary{}, &fakeRemote{}, &fakeFlusher{})
	tests := []struct {
		name       string
		input      string
		host       string
		intercept  bool
		blocked    *library.Match
		redirected *library.Match
	}{
		{"a subdomain", "api.example.com", "api.example.com", true, nil, nil},
		{"a pasted address", "https://Sub.Example.com/path?q=1", "sub.example.com", true, nil, nil},
		{"a trailing dot", "example.com.", "example.com", true, nil, nil},
		{"a domain not listed", "example.net", "example.net", false, nil, nil},
		{"a domain a host list blocks", "ads.example.net", "ads.example.net", false, &library.Match{List: "Hosts", Entry: "ads.example.net"}, nil},
		{"a domain a rule redirects", "search.example.net", "search.example.net", false, &library.Match{List: "Hosts", Entry: "ads.example.net"}, &library.Match{List: "Example", Entry: "||search.example.net^$dnsrewrite=safe.example.net"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := svc.CheckHost(adminContext(t), tt.input)
			if err != nil || got.Host != tt.host || (len(got.Matches) > 0) != tt.intercept || !reflect.DeepEqual(got.Blocked, tt.blocked) || !reflect.DeepEqual(got.Redirected, tt.redirected) {
				t.Errorf("CheckHost(%q) = %+v, %v, want host %s intercepted %v blocked by %+v redirected by %+v", tt.input, got, err, tt.host, tt.intercept, tt.blocked, tt.redirected)
			}
		})
	}

	if _, err := svc.CheckHost(t.Context(), "example.com"); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("CheckHost without a caller = %v, want an unauthorized error", err)
	}

	for _, bad := range []string{"", "localhost", "example", ".com", "a..com", "exa mple.com", "10.0.0.1", "https://example"} {
		if _, err := svc.CheckHost(adminContext(t), bad); fault.KindOf(err) != fault.Invalid {
			t.Errorf("CheckHost(%q) = %v, want an invalid error, since it isn't a domain like example.com", bad, err)
		}
	}
}

// fakeFlusher counts the flushes asked for and fails them with err.
type fakeFlusher struct {
	flushes int
	err     error
}

func (f *fakeFlusher) Flush(context.Context) error {
	f.flushes++

	return f.err
}

// fakeRemote counts the updates asked for, and reports one running until asked otherwise.
type fakeRemote struct {
	updates int
	done    bool
}

func (f *fakeRemote) Refresh() { f.updates++ }

func (f *fakeRemote) IsRefreshing() bool { return f.updates > 0 && !f.done }

func adminContext(t *testing.T) context.Context {
	t.Helper()

	return auth.WithCaller(t.Context(), auth.NewUserCaller(models.User{Username: "admin", Admin: true}))
}

// newDB returns a database holding a remote ruleset that was downloaded and one that failed.
func newDB(t *testing.T) *db.Client {
	t.Helper()

	conn, err := db.New(t.Context(), filepath.Join(t.TempDir(), "silencio.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() })

	remotes := []*models.RemoteRuleset{
		{URL: "https://example.org/broken.txt", Key: "broken-00000000", Error: "server answered 404 Not Found"},
		{URL: "https://lists.example.com/ads.txt", Key: "ads-1a2b3c4d", Bytes: 2048},
	}
	if _, err := conn.RemoteRulesets.Update(t.Context(), remotes); err != nil {
		t.Fatal(err)
	}

	return conn
}

func TestGetRemoteRulesets(t *testing.T) {
	svc := New(newDB(t), fakeLibrary{}, &fakeRemote{}, &fakeFlusher{})

	if _, err := svc.GetRemoteRulesets(t.Context()); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("GetRemoteRulesets without a caller = %v, want an unauthorized error", err)
	}

	list, err := svc.GetRemoteRulesets(adminContext(t))
	if err != nil || len(list) != 2 || list[0].Error == "" || list[1].Bytes != 2048 {
		t.Errorf("GetRemoteRulesets() as admin = %+v, %v, want the failing one then the good one, by URL", list, err)
	}
}

func TestRefreshRulesets(t *testing.T) {
	source := &fakeRemote{}
	svc := New(newDB(t), fakeLibrary{}, source, &fakeFlusher{})

	if err := svc.RefreshRulesets(t.Context()); fault.KindOf(err) != fault.Unauthorized || source.updates != 0 {
		t.Errorf("RefreshRulesets without a caller = %v after %d updates, want an unauthorized error and none", err, source.updates)
	}

	if err := svc.RefreshRulesets(adminContext(t)); err != nil || source.updates != 1 {
		t.Errorf("RefreshRulesets() as admin = %v after %d updates, want one asked for", err, source.updates)
	}

	if status, err := svc.GetReloadStatus(adminContext(t)); err != nil || !status.Updating {
		t.Errorf("GetReloadStatus() after RefreshRulesets = %+v, %v, want an update running", status, err)
	}

	source.done = true
	if status, err := svc.GetReloadStatus(adminContext(t)); err != nil || status.Updating {
		t.Errorf("GetReloadStatus() after the update = %+v, %v, want none running", status, err)
	}
}
